//! HTTP 客户端与请求指纹。
//!
//! 指纹与官方 CLI（@aliyun-meoo/cli）一致：
//! ```text
//! Content-Type: application/json
//! X-Meoo-Client: cli
//! X-Meoo-CLI-Version: 0.5.8
//! X-Meoo-Request-Id: cli_req_<uuid v4>
//! Authorization: Bearer <apiKey>
//! OneDay-App-Id: <projectUrlId>       # 仅当有项目上下文
//! Accept: text/event-stream           # 仅 SSE
//! ```
//! 网页会话接口（Cookie）用网页端浏览器指纹：accept/cookie/referer/Chrome UA。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;

use crate::endpoints;

/// 普通 JSON 回包读取上限。
pub const JSON_LIMIT: usize = 4 * 1024 * 1024;
/// 网页 Cookie 接口回包读取上限（含较多权益字段）。
pub const WEB_LIMIT: usize = 2 * 1024 * 1024;

/// 上游 HTTP 回包（已读完整字节）。
pub struct HttpReply {
    pub status: u16,
    pub body: Value,
    pub raw: String,
}

impl HttpReply {
    pub fn from_bytes(status: u16, bytes: &[u8]) -> Self {
        let raw = String::from_utf8_lossy(bytes).to_string();
        let body = serde_json::from_slice::<Value>(bytes).unwrap_or(Value::Null);
        Self { status, body, raw }
    }

    /// HTTP 2xx 且业务包装没有 `success:false`。
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status) && self.body.get("success") != Some(&Value::Bool(false))
    }
}

/// 与宿主 `random.bytes` 生成 RFC 4122 v4 UUID（原 CLI 的 request-id 也是 v4）。
pub fn uuid_v4() -> Result<String> {
    let value = sdk::host("random.bytes", json!({ "length": 16 }))?;
    let mut bytes = BASE64_STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::new("主程序随机数据无效"))?;
    if bytes.len() != 16 {
        return Err(Error::new("主程序随机数据长度不符"));
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// 0..=65535 的随机数，用于重连/限流等待的抖动。
pub fn random_u16() -> u16 {
    let Ok(value) = sdk::host("random.bytes", json!({ "length": 2 })) else {
        return 0;
    };
    let Ok(bytes) = BASE64_STANDARD.decode(value.as_str().unwrap_or("")) else {
        return 0;
    };
    if bytes.len() != 2 {
        return 0;
    }
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// 官方 CLI 同款请求头（含随机 `X-Meoo-Request-Id`）。
pub fn cli_headers(api_key: &str, project: &str, accept_sse: bool) -> Result<Value> {
    let mut headers = json!({
        "Content-Type": "application/json",
        "X-Meoo-Client": "cli",
        "X-Meoo-CLI-Version": endpoints::CLI_VERSION,
        "X-Meoo-Request-Id": format!("cli_req_{}", uuid_v4()?),
        "Authorization": format!("Bearer {api_key}"),
    });
    if !project.is_empty() {
        headers["OneDay-App-Id"] = json!(project);
    }
    if accept_sse {
        headers["Accept"] = json!("text/event-stream");
    }
    Ok(headers)
}

/// 发一次控制面 / OpenAPI 请求并读完回包（不按状态码报错）。
pub fn request(
    api_key: &str,
    project: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout_ms: u64,
    limit: usize,
) -> Result<HttpReply> {
    request_with(api_key, project, method, path, body, &[], timeout_ms, limit)
}

/// 同 [`request`]，可追加额外请求头（如启动 Run 的 `Idempotency-Key`）。
pub fn request_with(
    api_key: &str,
    project: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
    timeout_ms: u64,
    limit: usize,
) -> Result<HttpReply> {
    let mut headers = cli_headers(api_key, project, false)?;
    for (name, value) in extra_headers {
        headers[*name] = json!(value);
    }
    let url = format!("{}{}", endpoints::BASE, path);
    let response = http::open_timeout(method, &url, headers, body, timeout_ms)?;
    let status = response.status;
    let bytes = response.bytes(limit)?;
    Ok(HttpReply::from_bytes(status, &bytes))
}

/// 取出业务码（`errCode` / `error.code` / `code`）。
pub fn error_code(body: &Value) -> String {
    for pointer in ["/errCode", "/error/code", "/error/errCode", "/code"] {
        if let Some(value) = body.pointer(pointer) {
            if let Some(text) = value.as_str() {
                let text = text.trim();
                if !text.is_empty() {
                    return text.to_string();
                }
            }
        }
    }
    String::new()
}

/// 清洗上游文本：去控制字符、压空白、限长。
pub fn clean_text(raw: &str, max_chars: usize) -> String {
    let compacted: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let compacted = compacted.split_whitespace().collect::<Vec<_>>().join(" ");
    compacted.chars().take(max_chars).collect()
}

/// 从上游错误体里取一段可读文案。
pub fn error_text(body: &Value, raw: &str) -> String {
    for pointer in [
        "/message",
        "/errMsg",
        "/error/message",
        "/msg",
        "/detail",
        "/error",
    ] {
        if let Some(value) = body.pointer(pointer) {
            if let Some(text) = value.as_str() {
                let cleaned = clean_text(text, 300);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
        }
    }
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('<') || raw.starts_with('{') || raw.starts_with('[') {
        return String::new();
    }
    clean_text(raw, 300)
}

/// 把失败回包翻成宿主认识的 Error（保留 HTTP 状态码，供宿主按错误策略处理）。
pub fn api_error(reply: &HttpReply, action: &str) -> Error {
    let upstream = error_code(&reply.body);
    let detail = error_text(&reply.body, &reply.raw);
    let status = if (400..600).contains(&reply.status) {
        reply.status
    } else {
        502
    };
    let scope_limited = status == 403
        && (detail.to_ascii_lowercase().contains("scope")
            || upstream.to_ascii_lowercase().contains("scope"));
    let message = if scope_limited {
        format!(
            "Meoo {action}失败：当前登录凭据的授权范围不足（{detail}）。官方 CLI 公开客户端只被允许申请 cli.compat 权限；网页授权登录请确认授权页未报 scope 错误，若仍不足请重新进行「网页设备授权登录」，或改用 meoo.com → 设置 → API 密钥 创建的 API Key"
        )
    } else if status == 401
        || matches!(
            upstream.as_str(),
            "NEED_LOGIN" | "LOGIN_INVALID" | "LOGIN_REQUIRED" | "TOKEN_INVALID" | "UNAUTHORIZED"
        )
    {
        format!(
            "Meoo 登录凭据无效或已过期（{action}）：请在账号里重新进行网页授权登录，或到 meoo.com → 设置 → API 密钥 重新生成后更新账号"
        )
    } else if status == 429 {
        if detail.is_empty() {
            format!("Meoo {action}被限流（HTTP 429），请稍后重试")
        } else {
            format!("Meoo {action}被限流（HTTP 429）：{detail}")
        }
    } else if detail.is_empty() {
        format!("Meoo {action}失败（HTTP {status}）")
    } else {
        format!("Meoo {action}失败（HTTP {status}）：{detail}")
    };
    let code = match status {
        401 => "meoo_auth",
        403 => "meoo_forbidden",
        429 => "meoo_rate_limited",
        _ => "meoo_upstream",
    };
    Error::http(status, message).with_code(code)
}

/// cli-compat 业务包装 `{success, data}` 拆包；OpenAPI 直出对象原样返回。
pub fn envelope_data(body: &Value) -> Value {
    let Some(data) = body.get("data") else {
        return body.clone();
    };
    let wrapped = body.get("success").is_some()
        || body.get("errCode").is_some()
        || body.get("code").is_some()
        || body
            .as_object()
            .is_some_and(|object| object.len() <= 3 && object.contains_key("message"));
    if wrapped {
        data.clone()
    } else {
        body.clone()
    }
}

/// 检查成功并拆出 data。
pub fn ok_data(reply: HttpReply, action: &str) -> Result<Value> {
    if !reply.is_success() {
        return Err(api_error(&reply, action));
    }
    Ok(envelope_data(&reply.body))
}

/// GET/POST 一个控制面 / OpenAPI JSON 接口，成功时返回拆包后的 data。
pub fn get_data(
    api_key: &str,
    project: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    action: &str,
    timeout_ms: u64,
) -> Result<Value> {
    let reply = request(api_key, project, method, path, body, timeout_ms, JSON_LIMIT)?;
    ok_data(reply, action)
}

/// 网页端接口（Cookie 会话）：accept/cookie/referer/浏览器 UA。
pub fn web_get(path: &str, cookie: &str, timeout_ms: u64) -> Result<HttpReply> {
    let headers = json!({
        "accept": "application/json",
        "cookie": cookie,
        "referer": endpoints::WEB_REFERER,
        "user-agent": endpoints::WEB_UA,
    });
    let url = format!("{}{}", endpoints::BASE, path);
    let response = http::open_timeout("GET", &url, headers, None, timeout_ms)?;
    let status = response.status;
    let bytes = response.bytes(WEB_LIMIT)?;
    Ok(HttpReply::from_bytes(status, &bytes))
}

/// 网页端接口：获取 Meoo 阿里云 SSO 登录地址（`data.loginUrl`）。
pub fn web_login_url(timeout_ms: u64) -> Result<String> {
    let headers = json!({
        "accept": "application/json",
        "referer": endpoints::WEB_REFERER,
        "user-agent": endpoints::WEB_UA,
    });
    let response = http::open_timeout(
        "GET",
        &format!("{}{}", endpoints::BASE, endpoints::WEB_LOGIN_URL_PATH),
        headers,
        None,
        timeout_ms,
    )?;
    let status = response.status;
    let bytes = response.bytes(WEB_LIMIT)?;
    let reply = HttpReply::from_bytes(status, &bytes);
    if !reply.is_success() {
        return Err(api_error(&reply, "获取 Meoo 网页登录地址"));
    }
    reply
        .body
        .pointer("/data/loginUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Error::http(502, "Meoo 未返回网页登录地址，请稍后重试"))
}

/// 网页 Cookie 是否已失效（401/403、NEED_LOGIN 系列业务码或 need_login）。
pub fn web_need_login(status: u16, body: &Value) -> bool {
    if matches!(status, 401 | 403) {
        return true;
    }
    if body.pointer("/data/need_login") == Some(&Value::Bool(true)) {
        return true;
    }
    matches!(
        error_code(body).as_str(),
        "NEED_LOGIN" | "LOGIN_INVALID" | "LOGIN_REQUIRED" | "NOT_LOGIN" | "UNAUTHORIZED"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_control_chars_and_limits() {
        assert_eq!(clean_text("  a\n\tb  ", 10), "a b");
        assert_eq!(clean_text("abcdef", 3), "abc");
    }

    #[test]
    fn reads_error_fields() {
        assert_eq!(error_code(&json!({ "errCode": "NEED_LOGIN" })), "NEED_LOGIN");
        assert_eq!(error_code(&json!({ "error": { "code": "X1" } })), "X1");
        assert_eq!(
            error_text(&json!({ "error": { "message": "bad thing" } }), ""),
            "bad thing"
        );
        assert_eq!(error_text(&Value::Null, "<html>502</html>"), "");
    }

    #[test]
    fn unwraps_cli_envelope_only() {
        let wrapped = json!({ "success": true, "data": { "account": {} } });
        assert_eq!(envelope_data(&wrapped), json!({ "account": {} }));
        let plain = json!({ "object": "agent_capabilities", "models": [] });
        assert_eq!(envelope_data(&plain), plain);
        let run = json!({ "run_id": "run_1", "conversation_id": "conv_1" });
        assert_eq!(envelope_data(&run), run);
    }

    #[test]
    fn detects_web_login_expiry() {
        assert!(web_need_login(401, &Value::Null));
        assert!(web_need_login(200, &json!({ "errCode": "NEED_LOGIN" })));
        assert!(web_need_login(200, &json!({ "data": { "need_login": true } })));
        assert!(!web_need_login(200, &json!({ "data": { "user_id": "1" } })));
    }
}