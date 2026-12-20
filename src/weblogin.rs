//! Meoo 网页登录：登录阿里云 SSO 后拿到 meoo.com 网页 Cookie，并自动创建个人 API Key。
//!
//! 为什么需要它：每日登录积分（签到）只认网页会话 Cookie（`oneday_sid` +
//! `login_oneday_ticket`），设备授权只发放 `meoo_ak_` API Key，拿不到网页 Cookie。
//! 因此主登录方式为「Meoo 网页登录」：
//!
//! 1. **桌面内嵌窗口**：插件先向 Meoo 申请阿里云 SSO 登录地址
//!    （`GET /api/auth/login_url?edition=personal`，回调固定为
//!    `https://meoo.com/aliyunLogin`），宿主内嵌窗口打开它；用户完成阿里云
//!    登录后，宿主在导航到 `/aliyunLogin?code=…&state=…` 前拦截并把回调交给
//!    `login.callback`。插件拿一次性 `code` 直接请求 `/aliyunLogin`，从
//!    `Set-Cookie` 取出 `oneday_sid` + `login_oneday_ticket` 网页 Cookie。
//! 2. **浏览器 / 手机面板（外置浏览器）**：宿主无法拦截系统浏览器导航，插件
//!    打开 `https://meoo.com/` 让用户在浏览器里登录；用户按 F12 从 meoo.com
//!    复制整行 Cookie 粘贴到宿主的「授权码或令牌」输入框提交，插件同样能拿到
//!    完整网页 Cookie。
//! 3. 拿到 Cookie 后由 `account::normalize` 校验 `/api/v1/user/me`，再用 Cookie
//!    调 `/api/v1/cli/auth/approve` 自动批准 CLI 授权会话换取 `meoo_ak_` API Key，
//!    同一账号同时保存 API Key（对话）与网页 Cookie（每日签到）。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use url::Url;

use crate::{account, client, endpoints, login, oauth};

/// 登录窗口允许访问的域名：Meoo 主站 + 阿里云 SSO 登录域名。
pub const ALLOWED_HOSTS: &[&str] = &[
    "meoo.com",
    "www.meoo.com",
    "aliyun.com",
    "account.aliyun.com",
    "passport.aliyun.com",
    "signin.aliyun.com",
    "login.aliyun.com",
    "oauth.aliyun.com",
];

/// 与 `sdk::cookie_login::start` 的宿主会话 TTL 对齐（5 分钟）。
pub const TTL_MS: i64 = 5 * 60 * 1000;

const EMBEDDED_INSTRUCTIONS: &str = "请在官方登录窗口完成 Meoo 登录（阿里云账号密码 / 短信验证码 / 扫码）；登录回调会自动换取 meoo.com 网页 Cookie 并创建个人 API Key，可直接对话与每日签到。若窗口没有自动完成，可把 meoo.com 的整行 Cookie（含 oneday_sid 与 login_oneday_ticket）粘贴到下方提交。";

const EXTERNAL_INSTRUCTIONS: &str = "已在新标签页打开 Meoo 官网，请完成阿里云账号登录。登录成功后按 F12 → Network → 点任意 meoo.com 请求 → 复制 Request Headers 里的整行 Cookie（也可在 Application → Cookies → https://meoo.com 里复制 oneday_sid 与 login_oneday_ticket 拼成 `oneday_sid=…; login_oneday_ticket=…`），粘贴到下方「授权码或令牌」输入框提交；插件会自动换好个人 API Key，对话与每日签到都可直接用。";

const EMBEDDED_HINT: &str = "请在官方登录窗口完成 Meoo 登录（阿里云账号密码 / 短信验证码 / 扫码）…";

const EXTERNAL_HINT: &str = "请在浏览器完成 Meoo 登录，然后把 meoo.com 的整行 Cookie（含 oneday_sid 与 login_oneday_ticket）粘贴到下方提交…";

fn host_allowed(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !host.is_empty()
        && ALLOWED_HOSTS.iter().any(|item| {
            let item = item.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
            host == item || host.ends_with(&format!(".{item}"))
        })
}

fn is_meoo_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host == "meoo.com" || host == "www.meoo.com"
}

fn is_meoo_redirect(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.host_str().is_some_and(is_meoo_host)
        && url.path() == endpoints::WEB_ALIYUN_CALLBACK_PATH
        && url.query().is_none()
        && url.fragment().is_none()
}

/// 校验 Meoo `login_url` 返回的阿里云 SSO 地址，返回 `(原始地址, state)`。
fn validate_login_url(raw: &str) -> Result<(String, String)> {
    let raw = raw.trim();
    let url = Url::parse(raw).map_err(|_| Error::http(502, "Meoo 返回的网页登录地址无效，请稍后重试"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !url.host_str().is_some_and(host_allowed)
    {
        return Err(Error::http(502, "Meoo 返回的网页登录地址不在允许的登录域名内"));
    }
    let pairs: Vec<_> = url.query_pairs().collect();
    let states: Vec<_> = pairs.iter().filter(|(key, _)| key == "state").collect();
    if states.len() != 1 {
        return Err(Error::http(502, "Meoo 网页登录地址缺少有效的 state 参数"));
    }
    let state = states[0].1.trim();
    if state.is_empty() || state.len() > 256 || state.chars().any(char::is_control) {
        return Err(Error::http(502, "Meoo 网页登录地址的 state 参数无效"));
    }
    let redirects: Vec<_> = pairs.iter().filter(|(key, _)| key == "redirect_uri").collect();
    if redirects.len() != 1 {
        return Err(Error::http(502, "Meoo 网页登录地址缺少回调参数"));
    }
    let redirect = Url::parse(redirects[0].1.as_ref())
        .map_err(|_| Error::http(502, "Meoo 网页登录回调地址无效"))?;
    if !is_meoo_redirect(&redirect) {
        return Err(Error::http(502, "Meoo 网页登录回调地址与预期不符，请更新插件后重试"));
    }
    Ok((raw.to_string(), state.to_string()))
}

#[allow(dead_code)]
struct SsoCallback {
    url: String,
    code: String,
}

/// 解析阿里云 SSO 回跳 `https://meoo.com/aliyunLogin?code=…&state=…`，
/// 校验 host / path / 单值参数以及 state 与本次登录一致。
fn parse_sso_callback(raw: &str, expected_state: &str) -> Result<SsoCallback> {
    let raw = raw.trim();
    if expected_state.is_empty() {
        return Err(Error::http(
            400,
            "当前登录流程需要粘贴 meoo.com 的整行 Cookie（含 oneday_sid 与 login_oneday_ticket），不是回调地址；请重新发起「Meoo 网页登录」",
        ));
    }
    let url = Url::parse(raw).map_err(|_| Error::http(400, "Meoo 登录回调地址无效，请重新发起「Meoo 网页登录」"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default() != Some(443)
        || !url.host_str().is_some_and(is_meoo_host)
        || url.path() != endpoints::WEB_ALIYUN_CALLBACK_PATH
        || url.fragment().is_some()
    {
        return Err(Error::http(400, "Meoo 登录回调地址不属于本次登录，请重新发起「Meoo 网页登录」"));
    }
    let pairs: Vec<_> = url.query_pairs().collect();
    let errors: Vec<_> = pairs.iter().filter(|(key, value)| key == "error" && !value.trim().is_empty()).collect();
    if let Some((_, error)) = errors.first() {
        let reason = client::clean_text(error, 80);
        return Err(Error::http(
            400,
            format!("Meoo 登录未成功（{reason}），请重新发起「Meoo 网页登录」"),
        ));
    }
    let codes: Vec<_> = pairs.iter().filter(|(key, _)| key == "code").collect();
    if codes.len() != 1 {
        return Err(Error::http(400, "Meoo 登录回调缺少授权码，请重新发起「Meoo 网页登录」"));
    }
    let code = codes[0].1.trim();
    if code.is_empty() || code.len() > 8192 || code.chars().any(char::is_control) {
        return Err(Error::http(400, "Meoo 登录回调的授权码无效，请重新发起「Meoo 网页登录」"));
    }
    let states: Vec<_> = pairs.iter().filter(|(key, _)| key == "state").collect();
    if states.len() != 1 || states[0].1.trim() != expected_state {
        return Err(Error::http(400, "Meoo 登录回调与本轮登录不匹配，请重新发起「Meoo 网页登录」"));
    }
    Ok(SsoCallback {
        url: raw.to_string(),
        code: code.to_string(),
    })
}

/// 从 `Set-Cookie` 头拼出 `name=value; name2=value2` 形式的网页 Cookie。
/// 同名 Cookie 以后出现的非空值为准，忽略空值 / 删除指令与属性段。
fn cookies_from_set_cookie(values: &[String]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for value in values {
        let first = value.split(';').next().unwrap_or("").trim();
        let Some((name, val)) = first.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.is_empty()
            || val.is_empty()
            || name.len() > 128
            || val.len() > 8192
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            continue;
        }
        if let Some(existing) = pairs.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name)) {
            existing.1 = val.to_string();
        } else {
            pairs.push((name.to_string(), val.to_string()));
        }
    }
    pairs
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// 用一次性阿里云 SSO `code` 请求 Meoo `/aliyunLogin`，从响应的 `Set-Cookie`
/// 取出网页 Cookie（`oneday_sid` + `login_oneday_ticket`）。
pub fn exchange_sso_callback(raw_url: &str, expected_state: &str) -> Result<String> {
    let callback = parse_sso_callback(raw_url, expected_state)?;
    let headers = json!({
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "zh-CN,zh;q=0.9",
        "referer": endpoints::WEB_REFERER,
        "user-agent": endpoints::WEB_UA,
    });
    let response = http::open_timeout("GET", &callback.url, headers, None, 20_000)
        .map_err(|error| Error::http(502, format!("Meoo 登录回调兑换失败：{}", error.message)))?;
    let status = response.status;
    let mut values: Vec<String> = response
        .header_values("set-cookie")
        .into_iter()
        .map(str::to_string)
        .collect();
    if values.is_empty() {
        if let Some(value) = response
            .headers
            .get("set-cookie")
            .or_else(|| response.headers.get("Set-Cookie"))
        {
            match value {
                Value::String(text) => values.push(text.clone()),
                Value::Array(items) => {
                    for item in items {
                        if let Some(text) = item.as_str() {
                            values.push(text.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // 读完并丢弃 HTML 正文，确保连接正常收尾。
    let _ = response.bytes(512 * 1024);
    if !(200..300).contains(&status) {
        return Err(Error::http(
            502,
            format!("Meoo 登录回调兑换失败（HTTP {status}），请重新发起「Meoo 网页登录」"),
        ));
    }
    let cookie = cookies_from_set_cookie(&values);
    if !account::has_required_cookies(&cookie) {
        return Err(Error::http(
            400,
            "Meoo 登录回调未返回有效的网页 Cookie——授权码可能已过期或已被使用，请重新发起「Meoo 网页登录」",
        ));
    }
    if cookie.len() > 16_384 || !cookie.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' ') {
        return Err(Error::http(400, "Meoo 网页登录返回的 Cookie 格式无效或过长"));
    }
    Ok(cookie)
}

fn looks_like_http_url(raw: &str) -> bool {
    let raw = raw.trim();
    raw.starts_with("https://") || raw.starts_with("http://")
}

fn is_meoo_error_url(raw: &str) -> bool {
    Url::parse(raw.trim()).ok().is_some_and(|url| {
        url.host_str().is_some_and(is_meoo_host) && url.path() == "/login/error"
    })
}

pub fn start(params: &Value) -> Result<Value> {
    let payload = &params["payload"];
    if let Some(index) = payload.get("methodIndex").and_then(Value::as_u64) {
        if index != 0 {
            return Err(Error::http(400, "Meoo 网页登录方式无效，请重新选择"));
        }
    }
    let external = payload.get("mode").and_then(Value::as_str) == Some("external");
    let (name, project_input) = login::login_fields(payload)?;
    let (login_url, sso_state) = if external {
        (format!("{}/", endpoints::BASE), String::new())
    } else {
        let raw = client::web_login_url(15_000)
            .map_err(|error| Error::http(502, format!("获取 Meoo 网页登录地址失败：{}", error.message)))?;
        validate_login_url(&raw)?
    };
    let mut started = sdk::cookie_login::start(endpoints::PROVIDER_ID, endpoints::BASE, ALLOWED_HOSTS)?;
    let flow = started["flow"]
        .as_str()
        .filter(|flow| flow.starts_with("cookie_login_") && flow.len() <= 128)
        .ok_or_else(|| Error::http(503, "宿主未创建有效的 Meoo 网页登录流程"))?
        .to_string();
    let created = oauth::now()?;
    // 不占用 login scope 状态（宿主只在交互式/回调型登录的 login.start 注入 flow，
    // 普通 Cookie 登录在 start 阶段没有 login flow）；把本次登录的附加参数一起放进
    // 宿主 session，callback / poll 从 session 里读取。
    let mut session = sdk::session_get(&flow)?;
    session["web"] = json!({
        "created_at": created,
        "name": name,
        "project_url_id": project_input,
        "mode": if external { "external" } else { "embedded" },
        "sso_state": sso_state
    });
    sdk::session_put(&flow, session, TTL_MS)?;
    started["url"] = json!(login_url);
    started["allowed_hosts"] = json!(ALLOWED_HOSTS);
    started["external_browser"] = json!(external);
    started["instructions"] = json!(if external { EXTERNAL_INSTRUCTIONS } else { EMBEDDED_INSTRUCTIONS });
    started["login_ui"] = json!({
        "browserMode": if external { "external" } else { "plugin" },
        "manualCallback": true,
        "callbackInput": "code",
        "cookieCapture": null,
        "captureCallback": true,
        "loopbackTargets": []
    });
    Ok(started)
}

/// 宿主拦截阿里云 SSO 回调（或用户粘贴 Cookie）后调用 `login.callback`：
/// 先校验并兑换 SSO `code` → 网页 Cookie，再把备注名 / 项目 urlId 带进
/// `account::normalize`，由它校验 Cookie → 换 API Key → 解析项目 → 保存账号。
pub fn callback(params: &Value) -> Result<Value> {
    let flow = login::flow(params)?;
    let session = sdk::session_get(&flow).unwrap_or(Value::Null);
    if session["provider"] != endpoints::PROVIDER_ID
        || session["state"] != "waiting"
        || session["web"].as_object().is_none()
    {
        return Ok(json!({
            "state": "failed",
            "message": "Meoo 网页登录状态已变化或已过期，请重新发起「Meoo 网页登录」"
        }));
    }
    let web = &session["web"];
    let name = web["name"].as_str().unwrap_or("").to_string();
    let project = web["project_url_id"].as_str().unwrap_or("").to_string();
    let expected_state = web["sso_state"].as_str().unwrap_or("").to_string();
    let result = (|| -> Result<Value> {
        let url_field = params["url"].as_str().unwrap_or("").trim();
        let code_field = params["code"].as_str().unwrap_or("").trim();
        let callback_url = if looks_like_http_url(url_field) {
            Some(url_field)
        } else if looks_like_http_url(code_field) {
            Some(code_field)
        } else {
            None
        };
        let mut effective = params.clone();
        if let Some(callback_url) = callback_url {
            if is_meoo_error_url(callback_url) {
                return Err(Error::http(
                    400,
                    "Meoo 登录失败或被取消（阿里云 SSO 返回错误页），请重新发起「Meoo 网页登录」",
                ));
            }
            let cookie = exchange_sso_callback(callback_url, &expected_state)?;
            effective["code"] = json!(cookie);
        }
        sdk::cookie_login::callback(endpoints::PROVIDER_ID, &effective, |input| {
            let mut input = input.clone();
            let payload = input["source"]["payload"].clone();
            input["source"]["payload"] = match payload {
                Value::Object(mut fields) => {
                    if !name.is_empty() && fields.get("name").is_none() {
                        fields.insert("name".to_string(), json!(name));
                    }
                    if !project.is_empty() && fields.get("projectUrlId").is_none() {
                        fields.insert("projectUrlId".to_string(), json!(project));
                    }
                    Value::Object(fields)
                }
                Value::String(cookie) => json!({
                    "cookie": cookie,
                    "name": name,
                    "projectUrlId": project
                }),
                other => other,
            };
            account::normalize(&input)
        })
    })();
    result
}

pub fn poll(flow: &str) -> Result<Value> {
    let pending = sdk::session_get(flow).unwrap_or(Value::Null);
    if pending["provider"] == endpoints::PROVIDER_ID && pending["state"] == "waiting" {
        let external = pending["web"]["mode"].as_str() == Some("external");
        return Ok(json!({
            "state": "pending",
            "hint": if external { EXTERNAL_HINT } else { EMBEDDED_HINT }
        }));
    }
    Ok(json!({
        "state": "failed",
        "message": "Meoo 网页登录已取消或过期，请重新发起"
    }))
}

#[cfg(test)]
mod tests {
    use crate::account::REQUIRED_COOKIES;

    use super::*;

    const SAMPLE_LOGIN_URL: &str = "https://account.aliyun.com/sso/login.htm?response_type=code&client_id=oneday&redirect_uri=https%3A%2F%2Fmeoo.com%2FaliyunLogin&scope=openid&state=abc123state&biz_variant=personal";

    #[test]
    fn validates_meoo_login_url_and_extracts_state() {
        let (url, state) = validate_login_url(SAMPLE_LOGIN_URL).unwrap();
        assert_eq!(url, SAMPLE_LOGIN_URL);
        assert_eq!(state, "abc123state");
    }

    #[test]
    fn rejects_unexpected_login_urls() {
        assert!(validate_login_url("http://account.aliyun.com/sso/login.htm?state=x&redirect_uri=https%3A%2F%2Fmeoo.com%2FaliyunLogin").is_err());
        assert!(validate_login_url("https://evil.example.com/sso?state=x&redirect_uri=https%3A%2F%2Fmeoo.com%2FaliyunLogin").is_err());
        assert!(validate_login_url("https://account.aliyun.com/sso?state=x&redirect_uri=https%3A%2F%2Fevil.example%2Fcb").is_err());
        assert!(validate_login_url("https://account.aliyun.com/sso?redirect_uri=https%3A%2F%2Fmeoo.com%2FaliyunLogin").is_err());
    }

    #[test]
    fn parses_sso_callback_and_checks_state() {
        let parsed = parse_sso_callback(
            "https://meoo.com/aliyunLogin?code=one_time_code&state=abc123state",
            "abc123state",
        )
        .unwrap();
        assert_eq!(parsed.code, "one_time_code");
        assert_eq!(parsed.url, "https://meoo.com/aliyunLogin?code=one_time_code&state=abc123state");
        assert!(parse_sso_callback("https://meoo.com/aliyunLogin?code=c&state=other", "abc123state").is_err());
        assert!(parse_sso_callback("https://evil.example/aliyunLogin?code=c&state=abc123state", "abc123state").is_err());
        assert!(parse_sso_callback("https://meoo.com/aliyunLogin?state=abc123state", "abc123state").is_err());
        assert!(parse_sso_callback("https://meoo.com/aliyunLogin?code=c&code=d&state=abc123state", "abc123state").is_err());
        assert!(parse_sso_callback("https://meoo.com/aliyunLogin?error=access_denied&code=c&state=abc123state", "abc123state").is_err());
        assert!(parse_sso_callback("https://meoo.com/aliyunLogin?code=c&state=abc123state", "").is_err());
    }

    #[test]
    fn builds_cookie_header_from_set_cookie_headers() {
        let headers = vec![
            format!("{}=sid_value; Path=/; Domain=.meoo.com; HttpOnly; Secure", REQUIRED_COOKIES[0]),
            format!("{}=ticket_value; Path=/; Max-Age=3600", REQUIRED_COOKIES[1]),
            format!("{}=", REQUIRED_COOKIES[0]),
            "oneday_sid=latest_sid; Path=/".to_string(),
            "other_cookie=abc%3D123; Path=/".to_string(),
        ];
        let cookie = cookies_from_set_cookie(&headers);
        assert_eq!(
            cookie,
            "oneday_sid=latest_sid; login_oneday_ticket=ticket_value; other_cookie=abc%3D123"
        );
        assert!(account::has_required_cookies(&cookie));
    }

    #[test]
    fn incomplete_or_deleted_cookies_fail_required_check() {
        let cookie = cookies_from_set_cookie(&[
            format!("{}=", REQUIRED_COOKIES[0]),
            format!("{}=", REQUIRED_COOKIES[1]),
        ]);
        assert_eq!(cookie, "");
        assert!(!account::has_required_cookies(&cookie));
    }
}