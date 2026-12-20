//! Meoo 账号：`meoo_ak_` API Key + 可选网页 Cookie（签到用）+ 项目 urlId。
//!
//! 登录时在线校验：
//! 1. `/open/v1/cli-compat/account/identity` 确认 API Key 并取 user_id；
//! 2. 解析项目（显式填写 > 身份默认项目 > 唯一项目 > 自动创建；多项目必须显式指定）；
//! 3. 若填了网页 Cookie，用 `/api/v1/user/me`（网页端同款指纹）校验归属同一账号。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{client, endpoints, project};

/// 必含的网页 Cookie 名（与 meoo.com 签到链路一致）。
pub const REQUIRED_COOKIES: [&str; 2] = ["oneday_sid", "login_oneday_ticket"];

pub fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .unwrap_or_default()
}

/// 字符串或数字都按文本取（urlId / user_id 可能是数字）。
pub fn scalar(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        match value.get(*key) {
            Some(Value::String(text)) => {
                let text = text.trim();
                if !text.is_empty() {
                    return text.to_string();
                }
            }
            Some(Value::Number(number)) => return number.to_string(),
            _ => {}
        }
    }
    String::new()
}

pub fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse::<f64>().ok()))
        .filter(|number| number.is_finite())
}

pub fn clean(raw: &str, max_chars: usize) -> String {
    client::clean_text(raw, max_chars)
}

/// 令牌尾号（仅公开用于展示）。
pub fn tail(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 4 {
        "****".into()
    } else {
        chars[chars.len() - 4..].iter().collect()
    }
}

fn strip_bearer(raw: &str) -> String {
    let mut token = raw.trim().to_string();
    while token
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        token = token[7..].trim().to_string();
    }
    token
}

/// 规范化网页 Cookie 粘贴文本（去掉 `Cookie:` 前缀、引号、换行）。
pub fn normalize_cookie(raw: &str) -> String {
    let mut text = raw.trim().to_string();
    if text.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("cookie:")) {
        text = text[7..].trim().to_string();
    }
    text = text.replace("\r\n", "; ").replace(['\n', '\r'], "; ");
    if text.len() >= 2
        && ((text.starts_with('"') && text.ends_with('"'))
            || (text.starts_with('\'') && text.ends_with('\'')))
    {
        text = text[1..text.len() - 1].trim().to_string();
    }
    text.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// 是否同时包含 `oneday_sid` 与 `login_oneday_ticket` 的非空值。
pub fn has_required_cookies(cookie: &str) -> bool {
    let mut found = [false; 2];
    for part in normalize_cookie(cookie).split(';') {
        let part = part.trim();
        let Some(index) = part.find('=') else {
            continue;
        };
        let (name, value) = (part[..index].trim(), part[index + 1..].trim());
        if value.is_empty() {
            continue;
        }
        for (slot, wanted) in REQUIRED_COOKIES.iter().enumerate() {
            if name == *wanted {
                found[slot] = true;
            }
        }
    }
    found.iter().all(|item| *item)
}

/// 项目 urlId 输入清洗：允许直接粘贴项目链接，取最后一段路径。
pub fn clean_project_input(raw: &str) -> Result<String> {
    let mut text = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    if text.contains("://") {
        let rest = text.split_once("://").map(|(_, rest)| rest).unwrap_or(text);
        let path = rest.split(['?', '#']).next().unwrap_or(rest);
        let candidate = path
            .split('/')
            .filter(|segment| !segment.trim().is_empty())
            .next_back()
            .or_else(|| path.split('/').next_back())
            .unwrap_or("");
        if candidate.is_empty() {
            return Err(Error::http(400, "无法从项目链接解析出 urlId，请直接填写项目 urlId"));
        }
        text = candidate;
    }
    let text = text.trim_matches('/');
    if text.is_empty()
        || text.len() > 200
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(Error::http(
            400,
            "项目 urlId 只能包含字母、数字以及 - _ . ~，长度不超过 200",
        ));
    }
    Ok(text.to_string())
}

/// 是否 OAuth 网页授权账号（`authType: "oauth"`，凭据为 accessToken / refreshToken）。
pub fn is_oauth(secret: &Value) -> bool {
    text(secret, &["authType"]).eq_ignore_ascii_case("oauth")
        || (text(secret, &["apiKey"]).is_empty()
            && !text(secret, &["accessToken", "access_token"]).is_empty())
}

/// 从当前宿主账号记录里取可直接放入 `Authorization: Bearer` 的值：
/// API Key 账号取 `apiKey`，OAuth 账号取 `accessToken`。
pub fn bearer(secret: &Value) -> Result<String> {
    let raw = if is_oauth(secret) {
        text(secret, &["accessToken", "access_token"])
    } else {
        text(secret, &["apiKey"])
    };
    let key = strip_bearer(&raw);
    if key.is_empty() {
        let message = if is_oauth(secret) {
            "Meoo 网页授权凭据缺少访问令牌，请重新进行网页授权登录"
        } else {
            "Meoo 账号缺少 API Key，请重新添加账号"
        };
        return Err(Error::http(401, message).with_code("meoo_auth"));
    }
    Ok(key)
}

/// 读取当前账号；OAuth 访问令牌临近过期时先续期（API Key 账号直接返回）。
pub fn prepare() -> Result<Value> {
    let record = current()?;
    crate::oauth::ensure_fresh(&record)?;
    current()
}

/// 从凭据里取网页 Cookie（未绑定则为空）。
pub fn web_cookie(secret: &Value) -> String {
    normalize_cookie(&text(secret, &["webCookie"]))
}

/// 当前账号记录（宿主注入的 `account.get`），并确认属于本提供商。
pub fn current() -> Result<Value> {
    let record = sdk::account()?;
    if record["id"].as_str().map(str::is_empty).unwrap_or(true)
        || record["provider"].as_str() != Some(endpoints::PROVIDER_ID)
    {
        return Err(Error::http(409, "Meoo 当前账号不属于所选提供商").with_code("account_changed"));
    }
    Ok(record)
}

/// 长请求前后核对账号未切换（避免用旧凭据的结果去改新账号状态）。
pub fn ensure_current(record: &Value) -> Result<()> {
    let current = sdk::account()?;
    if ["id", "provider", "identity", "secret"]
        .iter()
        .any(|key| current[*key] != record[*key])
    {
        return Err(
            Error::http(409, "Meoo 账号或凭据已变化，已停止旧账号操作").with_code("account_changed"),
        );
    }
    Ok(())
}

/// 账号身份（同账号重新登录保持不变）。
pub fn identity(secret: &Value) -> String {
    let user_id = scalar(secret, &["userId", "user_id"]);
    if !user_id.is_empty() {
        return user_id;
    }
    if is_oauth(secret) {
        let openid = text(secret, &["openid"]);
        if !openid.is_empty() {
            return openid;
        }
        return format!("meoo-{}", tail(&text(secret, &["accessToken", "access_token"])));
    }
    format!("meoo-{}", tail(&text(secret, &["apiKey"])))
}

/// 公开视图（不含任何凭据明文）。
///
/// 宿主只接受官方公开键白名单（见 quwork / scnet 等插件的宿主校验反馈）：
/// 自定义键（如 apiKeyTail / hasApiKey / hasWebCookie / projectUrlId / loginType /
/// openid / scope）会被判「插件公开视图包含受保护内容或字段类型无效」，
/// 因此这里只用已验证的官方键，且值全部是标量（字符串 / 布尔 / 数字）。
pub fn view(secret: &Value) -> Value {
    let oauth = is_oauth(secret);
    let token = if oauth {
        text(secret, &["accessToken", "access_token"])
    } else {
        text(secret, &["apiKey"])
    };
    let user_id = scalar(secret, &["userId", "user_id"]);
    let name = text(secret, &["name"]);
    let refresh = text(secret, &["refreshToken", "refresh_token"]);
    let can_refresh = oauth && !refresh.is_empty();
    let mut view = json!({
        "name": if name.is_empty() { format!("Meoo {}", tail(&token)) } else { name },
        "uid": user_id,
        "userId": user_id,
        "tokenTail": tail(&token),
        "hasToken": !token.is_empty(),
        "hasCredentials": !token.is_empty(),
        "hasAccessToken": !token.is_empty(),
        "hasRefreshToken": can_refresh,
        "canRefresh": can_refresh,
        "desktop": false,
        "available": true
    });
    if oauth {
        let expires = crate::oauth::expires_at(secret);
        if expires > 0 {
            view["expiresAt"] = json!(expires);
        }
    }
    view
}

fn looks_like_cookie_text(text: &str) -> bool {
    let text = text.trim();
    !text.is_empty()
        && !text.starts_with("meoo_ak_")
        && !text.starts_with('{')
        && !text.starts_with('[')
        && text.contains('=')
}

fn cookie_pair(name: &str, value: &str) -> Option<String> {
    let name = name.trim();
    let value = value.trim();
    if name.is_empty()
        || value.is_empty()
        || name.len() > 128
        || value.len() > 8192
        || name
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b';' | b'=' | b','))
        || value.bytes().any(|byte| matches!(byte, b';' | b'\r' | b'\n'))
    {
        return None;
    }
    Some(format!("{name}={value}"))
}

fn meoo_domain(domain: &str) -> bool {
    let domain = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    domain == "meoo.com" || domain.ends_with(".meoo.com")
}

fn cookies_from_rows(rows: &[Value]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for row in rows {
        let Some(object) = row.as_object() else {
            let found = cookie_from_value(row, 2);
            if !found.is_empty() {
                parts.push(found);
            }
            continue;
        };
        if let Some(domain) = object.get("domain").and_then(Value::as_str) {
            if !domain.trim().is_empty() && !meoo_domain(domain) {
                continue;
            }
        }
        let name = object.get("name").and_then(Value::as_str).unwrap_or("");
        let value = object.get("value").and_then(Value::as_str).unwrap_or("");
        if let Some(pair) = cookie_pair(name, value) {
            parts.push(pair);
        }
    }
    parts.join("; ")
}

fn cookies_from_map(map: &serde_json::Map<String, Value>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (name, value) in map {
        if let Some(value) = value.as_str() {
            if let Some(pair) = cookie_pair(name, value) {
                parts.push(pair);
            }
        }
    }
    parts.join("; ")
}

/// 从宿主捕获结果 / 粘贴文本 / 凭据 JSON 中提取 meoo.com Cookie。
///
/// 兼容：整行 Cookie 字符串（可带 `Cookie:` 前缀）；JSON 里的 `cookie` / `cookieHeader` /
/// `cookies`（字符串、`{name,value,domain}` 数组或 `name -> value` 映射）；`headers.Cookie`；
/// 以及 JSON 字符串化的上述结构。数组里带域名的条目只保留 `meoo.com` / `*.meoo.com`。
fn cookie_from_value(value: &Value, depth: usize) -> String {
    if depth > 4 {
        return String::new();
    }
    match value {
        Value::String(raw) => {
            let text = raw.trim();
            if text.is_empty() {
                return String::new();
            }
            if text.starts_with('{') || text.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    let found = cookie_from_value(&parsed, depth + 1);
                    if !found.is_empty() {
                        return found;
                    }
                }
            }
            let normalized = normalize_cookie(text);
            if normalized.contains('=') {
                normalized
            } else {
                String::new()
            }
        }
        Value::Array(rows) => cookies_from_rows(rows),
        Value::Object(map) => {
            for key in [
                "webCookie",
                "web_cookie",
                "cookieHeader",
                "cookie_header",
                "cookieString",
                "cookie_string",
                "cookieText",
                "cookie_text",
                "cookie",
                "rawCookie",
                "raw_cookie",
                "cookies",
            ] {
                if let Some(field) = map.get(key) {
                    let found = cookie_from_value(field, depth + 1);
                    if !found.is_empty() {
                        return found;
                    }
                }
            }
            if let Some(Value::Object(headers)) = map.get("headers") {
                for (name, field) in headers {
                    if name.eq_ignore_ascii_case("cookie") {
                        let found = cookie_from_value(field, depth + 1);
                        if !found.is_empty() {
                            return found;
                        }
                    }
                }
            }
            if map.contains_key("oneday_sid")
                || map.contains_key("login_oneday_ticket")
                || map.contains_key("__meeo_device_id__")
            {
                let joined = cookies_from_map(map);
                if !joined.is_empty() {
                    return joined;
                }
            }
            for key in ["data", "payload", "storage", "cookieJson", "cookiesJson"] {
                if let Some(field) = map.get(key) {
                    let found = cookie_from_value(field, depth + 1);
                    if !found.is_empty() {
                        return found;
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

/// 规范化后的 Cookie 文本；没有 Cookie 时返回空串。
pub fn cookie_from_payload(payload: &Value) -> String {
    normalize_cookie(&cookie_from_value(payload, 0))
}

fn key_from_payload(payload: &Value) -> String {
    if let Some(raw) = payload.as_str() {
        let token = strip_bearer(raw);
        if token.starts_with("meoo_ak_") || !looks_like_cookie_text(&token) {
            return token;
        }
        return String::new();
    }
    for key in [
        "apiKey",
        "api_key",
        "accessToken",
        "access_token",
        "token",
        "key",
        "credential",
    ] {
        if let Some(raw) = payload.get(key).and_then(Value::as_str) {
            let token = strip_bearer(raw);
            if !token.is_empty() {
                return token;
            }
        }
    }
    String::new()
}

struct WebIdentity {
    user_id: String,
    name: String,
    tenant_id: String,
}

/// 用网页 Cookie 调 `/api/v1/user/me` 校验并读取网页身份与租户（团队账号批准授权时需要
/// `X-Tenant-Id`，个人账号为空）。
fn verify_web_cookie(cookie: &str) -> Result<WebIdentity> {
    let reply = client::web_get(endpoints::WEB_ME_PATH, cookie, 15_000)?;
    if client::web_need_login(reply.status, &reply.body) {
        return Err(Error::http(
            400,
            "Meoo 网页登录 Cookie 无效或已过期（NEED_LOGIN）：请重新发起「Meoo 网页登录」，或改用 API Key 并填写 meoo.com 的最新整行网页 Cookie",
        ));
    }
    if !reply.is_success() {
        let detail = client::error_text(&reply.body, &reply.raw);
        return Err(Error::http(
            400,
            format!("网页 Cookie 校验失败：{detail}"),
        ));
    }
    let data = client::envelope_data(&reply.body);
    let user_id = scalar(&data, &["user_id", "userId", "uid", "open_id", "id"]);
    let name = text(&data, &["username", "name", "nickname"]);
    let mut tenant_id = data
        .get("tenant")
        .map(|tenant| scalar(tenant, &["id", "tenant_id", "tenantId"]))
        .unwrap_or_default();
    if tenant_id.is_empty() {
        tenant_id = scalar(&data, &["tenant_id", "tenantId"]);
    }
    if tenant_id == "0"
        || tenant_id.len() > 64
        || !tenant_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        tenant_id.clear();
    }
    Ok(WebIdentity {
        user_id,
        name,
        tenant_id,
    })
}

/// 解析登录输入（`login.forms.v1`：manual / file_text / 宿主网页登录 Cookie 回调）。
pub fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let raw_payload = match source["kind"].as_str() {
        Some("manual") => {
            let payload = &source["payload"];
            let fields = payload
                .get("inputs")
                .filter(|value| value.is_object())
                .unwrap_or(payload)
                .clone();
            if let Some(index) = payload.get("methodIndex").and_then(Value::as_u64) {
                if index > 3 {
                    return Err(Error::http(400, "Meoo 登录方式已变化，请重新选择"));
                }
                if index == 0 {
                    return Err(Error::http(
                        400,
                        "该方式为 Meoo 网页登录，请通过「网页登录」入口发起",
                    ));
                }
                if index == 3 {
                    return Err(Error::http(
                        400,
                        "该方式为 Meoo 网页设备授权登录，请通过「网页登录」入口发起",
                    ));
                }
            }
            fields
        }
        Some("file_text") => {
            let raw = source["content"].as_str().unwrap_or("").trim();
            if raw.is_empty() {
                return Err(Error::http(400, "凭据文件为空"));
            }
            if raw.starts_with('{') {
                serde_json::from_str::<Value>(raw)
                    .map_err(|_| Error::http(400, "Meoo 凭据 JSON 无法解析"))?
            } else if looks_like_cookie_text(raw) {
                json!({ "cookie": raw })
            } else {
                json!({ "apiKey": raw })
            }
        }
        Some("file_base64") => {
            return Err(Error::http(
                400,
                "Meoo 不支持二进制文件导入，请粘贴 API Key 或文本凭据",
            ))
        }
        _ => {
            return Err(Error::http(
                400,
                "Meoo 请粘贴 meoo_ak_ 开头的 API Key（可另外填写网页 Cookie 以启用每日签到）",
            ))
        }
    };

    // 兼容「整段凭据 JSON / Cookie 文本贴在第一个输入框」。
    let mut payload = raw_payload;
    if let Some(raw) = payload
        .get("credentialJson")
        .or_else(|| payload.get("credentialText"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        payload = if raw.starts_with('{') {
            serde_json::from_str::<Value>(raw)
                .map_err(|_| Error::http(400, "Meoo 凭据 JSON 无法解析"))?
        } else if looks_like_cookie_text(raw) {
            json!({ "cookie": raw })
        } else {
            json!({ "apiKey": raw })
        };
    }

    let mut api_key = key_from_payload(&payload);
    let cookie = cookie_from_payload(&payload);
    // 宿主捕获的 Cookie JSON 里若带无关的 `token` / `key` 字段，不把它误当 API Key；
    // 仅当明确给了 apiKey 字段或值确实是 meoo_ak_ 时才走「API Key + Cookie」路径。
    if !api_key.is_empty() && !api_key.starts_with("meoo_ak_") && !cookie.is_empty() {
        let explicit_key = ["apiKey", "api_key"].iter().any(|key| {
            payload
                .get(*key)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        });
        if !explicit_key {
            api_key.clear();
        }
    }

    if !cookie.is_empty() {
        if !has_required_cookies(&cookie) {
            let message = if api_key.is_empty() {
                "Meoo 登录窗口没有返回完整的网页 Cookie（缺少 oneday_sid 或 login_oneday_ticket）：请重新发起「Meoo 网页登录」；网页 / 手机面板可改用「导入凭据文本」粘贴 meoo.com 的整行 Cookie，或用「Meoo API Key」并填写网页 Cookie"
            } else {
                "网页 Cookie 缺少必要字段：需同时包含 oneday_sid 与 login_oneday_ticket。请在浏览器打开 meoo.com → F12 → Network → 点任意 meoo.com 请求 → 复制 Request Headers 里的整行 Cookie"
            };
            return Err(Error::http(400, message));
        }
        if cookie.len() > 16_384 || !cookie.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ') {
            return Err(Error::http(400, "网页 Cookie 格式无效或过长"));
        }
    }

    if api_key.is_empty() && cookie.is_empty() {
        return Err(Error::http(400, "请填写 Meoo API Key（meoo_ak_ 开头）"));
    }

    // 网页登录（宿主内嵌官方登录窗口）只回传了 Cookie：用 Cookie 自动批准一个 CLI
    // 授权会话换取个人 API Key，让同一账号同时拥有对话凭据与签到 Cookie。
    let mut verified_web: Option<WebIdentity> = None;
    if api_key.is_empty() {
        let web = verify_web_cookie(&cookie)?;
        api_key = crate::device::mint_api_key(&cookie, &web.tenant_id)?;
        verified_web = Some(web);
    }

    if api_key.starts_with("meoo_project_service") {
        return Err(Error::http(
            400,
            "这是项目服务 AK，不是 API Key；请到 meoo.com → 设置 → API 密钥 里复制 meoo_ak_ 开头的那串",
        ));
    }
    if !api_key.starts_with("meoo_ak_") {
        return Err(Error::http(
            400,
            "Meoo API Key 应以 meoo_ak_ 开头，请到 meoo.com → 设置 → API 密钥 里复制",
        ));
    }
    if api_key.len() > 512 || !api_key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Error::http(400, "Meoo API Key 格式无效"));
    }

    let explicit_project = clean_project_input(&text(
        &payload,
        &["projectUrlId", "project_url_id", "projectId", "urlId", "url_id"],
    ))?;

    // 1) 在线确认 API Key 与身份。
    let ident = client::get_data(
        &api_key,
        "",
        "GET",
        endpoints::IDENTITY_PATH,
        None,
        "读取账号身份",
        20_000,
    )?;
    let user_id = scalar(&ident, &["user_id", "userId", "uid", "open_id", "id"]);
    if user_id.is_empty() {
        return Err(Error::http(
            502,
            "Meoo 身份接口校验通过但读不到 user_id，可能上游响应形态已变化",
        ));
    }
    let identity_name = text(&ident, &["name", "nickname", "username"]);
    let identity_project = scalar(&ident, &["project_url_id", "projectUrlId"]);

    // 2) 若绑定 / 登录带来 Cookie，校验其属于同一账号并可用。
    let mut cookie_name = String::new();
    if !cookie.is_empty() {
        let web = match verified_web {
            Some(web) => web,
            None => verify_web_cookie(&cookie)?,
        };
        cookie_name = web.name;
        if !web.user_id.is_empty() && web.user_id != user_id {
            return Err(Error::http(
                400,
                format!(
                    "网页 Cookie 属于另一个账号（uid: {}），与 API Key 账号（uid: {user_id}）不一致，无法绑定",
                    web.user_id
                ),
            ));
        }
    }

    // 3) 解析项目（urlId）。
    let project_url_id = project::resolve(&api_key, &explicit_project, &identity_project)?;

    let mut name = clean(&text(&payload, &["name", "remark"]), 80);
    if name.contains(&api_key) {
        name.clear();
    }
    if name.is_empty() {
        name = clean(&identity_name, 80);
    }
    if name.is_empty() {
        name = clean(&cookie_name, 80);
    }
    if name.is_empty() {
        name = format!("Meoo {}", tail(&api_key));
    }

    let mut secret = json!({
        "apiKey": api_key,
        "userId": user_id,
        "name": name,
        "projectUrlId": project_url_id,
        "tokenTail": tail(&api_key),
    });
    if !cookie.is_empty() {
        secret["webCookie"] = json!(cookie);
    }
    Ok(json!({
        "identity": identity(&secret),
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_cookie_text() {
        let raw = "Cookie: oneday_sid=abc; login_oneday_ticket=def\n";
        assert_eq!(normalize_cookie(raw), "oneday_sid=abc; login_oneday_ticket=def");
        assert_eq!(
            normalize_cookie("\"oneday_sid=a; login_oneday_ticket=b\""),
            "oneday_sid=a; login_oneday_ticket=b"
        );
        assert!(has_required_cookies("oneday_sid=a; login_oneday_ticket=b"));
        assert!(!has_required_cookies("oneday_sid=a"));
        assert!(!has_required_cookies("oneday_sid=; login_oneday_ticket=b"));
    }

    #[test]
    fn cleans_project_input() {
        assert_eq!(clean_project_input(" my-app ").unwrap(), "my-app");
        assert_eq!(
            clean_project_input("https://meoo.com/chat/my-app?tab=1").unwrap(),
            "my-app"
        );
        assert!(clean_project_input("ba d").is_err());
        assert_eq!(clean_project_input("").unwrap(), "");
    }

    #[test]
    fn derives_identity_and_view_without_leaking_secret() {
        let secret = json!({
            "apiKey": "meoo_ak_1234567890abcdef",
            "userId": "u_1",
            "name": "测试账号",
            "projectUrlId": "demo",
            "webCookie": "oneday_sid=a; login_oneday_ticket=b"
        });
        assert_eq!(identity(&secret), "u_1");
        let view = view(&secret);
        assert_eq!(view["tokenTail"], "cdef");
        assert_eq!(view["hasToken"], true);
        assert_eq!(view["hasCredentials"], true);
        assert_eq!(view["hasAccessToken"], true);
        assert_eq!(view["hasRefreshToken"], false);
        assert_eq!(view["canRefresh"], false);
        assert_eq!(view["userId"], "u_1");
        assert_eq!(view["uid"], "u_1");
        assert!(view.get("expiresAt").is_none());
        let text = view.to_string();
        assert!(!text.contains("meoo_ak_1234567890abcdef"));
        assert!(!text.contains("oneday_sid"));
        assert!(!text.contains("demo"));
        assert_host_whitelist(&view);
    }

    /// 宿主公开视图白名单（官方插件与社区实测可用键集）。
    const HOST_PUBLIC_KEYS: &[&str] = &[
        "name", "uid", "userId", "nickname", "email", "phone", "avatar", "accountId",
        "tokenTail", "hasToken", "hasCredentials", "hasAccessToken", "hasSession",
        "hasRefreshToken", "canRefresh", "desktopAuth", "desktop", "available",
        "edition", "editionLabel", "expiresAt", "updatedAt", "plan", "enterpriseName",
        "longLived", "source",
    ];

    fn assert_host_whitelist(view: &Value) {
        let object = view.as_object().expect("public 必须是对象");
        assert!(!object.is_empty());
        for (key, value) in object {
            assert!(HOST_PUBLIC_KEYS.contains(&key.as_str()), "公开视图出现白名单外的键：{key}");
            assert!(
                value.is_string() || value.is_boolean() || value.is_number(),
                "公开视图字段 {key} 不是标量"
            );
        }
    }

    #[test]
    fn reads_scalar_numbers() {
        assert_eq!(scalar(&json!({ "user_id": 12345 }), &["user_id"]), "12345");
        assert_eq!(number(&json!("12.5")), Some(12.5));
        assert_eq!(number(&json!(3)), Some(3.0));
    }

    #[test]
    fn reads_oauth_secret_without_leaking_tokens() {
        let secret = json!({
            "authType": "oauth",
            "accessToken": "at_secret_abcdef1234",
            "refreshToken": "rt_secret_9999",
            "expiresAt": 1_800_000_000_000i64,
            "scope": "cli.compat agent.run agent.read",
            "openid": "oid_1",
            "tenantId": "t_1",
            "userId": "u_2",
            "name": "授权账号",
            "projectUrlId": "demo"
        });
        assert!(is_oauth(&secret));
        assert!(!is_oauth(&json!({ "apiKey": "meoo_ak_x" })));
        assert_eq!(bearer(&secret).unwrap(), "at_secret_abcdef1234");
        assert_eq!(bearer(&json!({ "apiKey": "Bearer meoo_ak_1" })).unwrap(), "meoo_ak_1");
        assert_eq!(identity(&secret), "u_2");
        let mut without_user = secret.clone();
        without_user.as_object_mut().unwrap().remove("userId");
        assert_eq!(identity(&without_user), "oid_1");
        let view = view(&secret);
        assert_eq!(view["hasAccessToken"], true);
        assert_eq!(view["hasToken"], true);
        assert_eq!(view["hasRefreshToken"], true);
        assert_eq!(view["canRefresh"], true);
        assert_eq!(view["tokenTail"], "1234");
        assert_eq!(view["expiresAt"], 1_800_000_000_000i64);
        let text = view.to_string();
        assert!(!text.contains("at_secret_abcdef1234"));
        assert!(!text.contains("rt_secret_9999"));
        assert!(!text.contains("oid_1"));
        assert!(!text.contains("cli.compat"));
        assert_host_whitelist(&view);
    }

    #[test]
    fn extracts_captured_cookies_from_host_payload_shapes() {
        // 1) 宿主直接回传整行 Cookie 字符串。
        assert_eq!(
            cookie_from_payload(&json!("Cookie: oneday_sid=a; login_oneday_ticket=b")),
            "oneday_sid=a; login_oneday_ticket=b"
        );
        // 2) 字符串化的 JSON。
        let embedded = json!({"cookies": "oneday_sid=a; login_oneday_ticket=b"});
        assert_eq!(
            cookie_from_payload(&json!(embedded.to_string())),
            "oneday_sid=a; login_oneday_ticket=b"
        );
        // 3) 宿主 Cookie 数组：只保留 meoo.com 的条目。
        let rows = json!([
            {"name": "oneday_sid", "value": "a", "domain": ".meoo.com"},
            {"name": "login_oneday_ticket", "value": "b", "domain": "meoo.com"},
            {"name": "aliyun_session", "value": "z", "domain": ".aliyun.com"}
        ]);
        assert_eq!(
            cookie_from_payload(&json!({ "cookies": rows })),
            "oneday_sid=a; login_oneday_ticket=b"
        );
        // 4) headers.Cookie / name->value 映射。
        let headers = json!({"headers": {"Cookie": "oneday_sid=a; login_oneday_ticket=b"}});
        assert_eq!(
            cookie_from_payload(&headers),
            "oneday_sid=a; login_oneday_ticket=b"
        );
        let map = json!({"oneday_sid": "a", "login_oneday_ticket": "b"});
        let from_map = cookie_from_payload(&map);
        assert!(has_required_cookies(&from_map));
        assert!(from_map.contains("oneday_sid=a"));
        assert!(from_map.contains("login_oneday_ticket=b"));
        // 5) 普通 API Key / 空载荷不会被误判为 Cookie。
        assert_eq!(cookie_from_payload(&json!({"apiKey": "meoo_ak_123"})), "");
        assert_eq!(cookie_from_payload(&Value::Null), "");
        assert_eq!(key_from_payload(&json!("oneday_sid=a; login_oneday_ticket=b")), "");
        assert_eq!(key_from_payload(&json!("meoo_ak_123")), "meoo_ak_123");
    }

    #[test]
    fn rejects_removed_manual_methods_before_network() {
        let web = normalize(&json!({
            "source": { "kind": "manual", "payload": { "methodIndex": 0, "inputs": {} } }
        }));
        assert!(web.unwrap_err().message.contains("网页登录"));
        let device = normalize(&json!({
            "source": { "kind": "manual", "payload": { "methodIndex": 3, "inputs": {} } }
        }));
        assert!(device.unwrap_err().message.contains("网页登录"));
        let stale = normalize(&json!({
            "source": { "kind": "manual", "payload": { "methodIndex": 9, "inputs": {} } }
        }));
        assert!(stale.unwrap_err().message.contains("已变化"));
    }
}