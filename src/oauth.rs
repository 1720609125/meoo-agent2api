//! Meoo 官方 OAuth（Authorization Code + PKCE S256，公开客户端 + 本机回调）。
//!
//! 与官方 CLI（@aliyun-meoo/cli 0.5.8 `dist/lib/oauth.js`）一致：
//! - 授权：`GET https://meoo.com/oauth/authorize?client_id=…&redirect_uri=…&response_type=code&scope=…&state=…&code_challenge=…&code_challenge_method=S256`
//! - 换码：`POST https://meoo.com/oauth/token`（表单，公开客户端无 client_secret）
//! - 续期：`POST https://meoo.com/oauth/token` `grant_type=refresh_token`；刷新令牌每次轮换，
//!   旧值重放会吊销整个 Token Family，因此刷新前用 `refresh_guard` 记账、锁内回读再保存。
//!
//! 授权页会经 meoo.com 跳到阿里云 SSO（account.aliyun.com），必须顶层浏览器打开；
//! 本机回调路径与 CLI 一致：`/oauth/callback`。授权码 5 分钟一次性。
//!
//! 现状（0.2.2）：Meoo 只给官方 CLI 公开客户端批了 `cli.compat` scope，而 Agent
//! OpenAPI 需要 `agent.run` / `agent.read`，所以登录入口暂不暴露 OAuth 跳转回调；
//! 本模块的授权 / 换码 / 探测 / 续期代码保留，等 Meoo 给正式 OAuth Client 开放
//! Agent 权限后可直接启用。

#![allow(dead_code)]

use agent2api_wasm_sdk::{self as sdk, http, json, AccountLock, Error, Result, Value};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{account, client, endpoints, project};

/// 登录流程有效期（与 CLI 的 `AUTHORIZATION_TIMEOUT_MS` 一致：5 分钟）。
pub const TTL: i64 = 5 * 60 * 1000;
/// 访问令牌到期前的提前续期窗口。
pub const REFRESH_LEAD_MS: i64 = 5 * 60 * 1000;
/// 登录流程私有状态（`Scope::Login` 下）。
pub const STATE_KEY: &str = "meoo-oauth";
const TOKEN_LIMIT: usize = 64 * 1024;
const TOKEN_TIMEOUT_MS: u64 = 15_000;
const REFRESH_GUARD_KEY: &str = "meoo-oauth-refresh";

pub fn now() -> Result<i64> {
    let value = sdk::now();
    if value > 0 {
        Ok(value)
    } else {
        Err(Error::http(503, "主程序未提供有效时间"))
    }
}

pub fn random_bytes(length: usize) -> Result<Vec<u8>> {
    let value = sdk::host("random.bytes", json!({ "length": length }))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::http(503, "主程序随机数据无效"))?;
    if bytes.len() != length {
        return Err(Error::http(503, "主程序随机数据长度无效"));
    }
    Ok(bytes)
}

/// `base64url(randomBytes(32))`（无填充），与 CLI `createPkce()` 一致。
pub fn pkce_verifier() -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes(32)?))
}

/// `base64url(sha256(verifier))`，与 CLI `createPkce()` 一致。
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// 与 CLI 相同的授权地址与参数顺序。
pub fn authorize_url(redirect: &str, state: &str, challenge: &str) -> String {
    format!(
        "{}{}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        endpoints::BASE,
        endpoints::OAUTH_AUTHORIZE_PATH,
        endpoints::encode_segment(endpoints::OAUTH_CLIENT_ID),
        endpoints::encode_segment(redirect),
        endpoints::encode_segment(endpoints::OAUTH_SCOPE),
        endpoints::encode_segment(state),
        endpoints::encode_segment(challenge),
    )
}

fn form_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", form_component(key), form_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn exchange_form(code: &str, redirect_uri: &str, verifier: &str) -> String {
    form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", endpoints::OAUTH_CLIENT_ID),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ])
}

pub fn refresh_form(refresh_token: &str) -> String {
    form_encode(&[
        ("grant_type", "refresh_token"),
        ("client_id", endpoints::OAUTH_CLIENT_ID),
        ("refresh_token", refresh_token),
    ])
}

/// OAuth Token 响应（字段校验参照 CLI `requestToken`）。
#[derive(Clone, Debug)]
pub struct TokenSet {
    pub access: String,
    pub refresh: String,
    pub expires_in: i64,
    pub scope: String,
    pub openid: String,
    pub tenant: String,
}

fn token_text(body: &Value, key: &str) -> Option<String> {
    body.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn token_secret(body: &Value, key: &str) -> Option<String> {
    token_text(body, key).filter(|text| text.len() <= 8192 && text.bytes().all(|b| b.is_ascii_graphic()))
}

pub fn parse_token(body: &Value) -> Result<TokenSet> {
    let access = token_secret(body, "access_token")
        .ok_or_else(|| Error::http(502, "Meoo OAuth Token 响应缺少 access_token"))?;
    let refresh = token_secret(body, "refresh_token")
        .ok_or_else(|| Error::http(502, "Meoo OAuth Token 响应缺少 refresh_token"))?;
    let token_type = body.get("token_type").and_then(Value::as_str).unwrap_or("");
    if !token_type.eq_ignore_ascii_case("Bearer") {
        return Err(Error::http(502, "Meoo OAuth Token 响应 token_type 不是 Bearer"));
    }
    let expires_in = account::number(&body["expires_in"])
        .filter(|value| *value > 0.0 && *value <= 315_576_000.0)
        .map(|value| value as i64)
        .ok_or_else(|| Error::http(502, "Meoo OAuth Token 响应 expires_in 无效"))?;
    Ok(TokenSet {
        access,
        refresh,
        expires_in,
        scope: token_text(body, "scope").unwrap_or_default(),
        openid: token_secret(body, "openid").unwrap_or_default(),
        tenant: token_secret(body, "tenant_id").unwrap_or_default(),
    })
}

fn with_description(message: String, description: &str) -> String {
    if description.is_empty() {
        message
    } else {
        format!("{message}：{description}")
    }
}

fn token_error(status: u16, body: &Value, action: &str) -> Error {
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let description = body
        .get("error_description")
        .and_then(Value::as_str)
        .map(|text| client::clean_text(text, 200))
        .unwrap_or_default();
    match code.as_str() {
        "invalid_grant" => Error::http(
            401,
            with_description(
                format!("Meoo {action}失败：授权已失效、已过期或已被使用（invalid_grant），请重新进行网页授权登录"),
                &description,
            ),
        )
        .with_code("meoo_auth"),
        "invalid_client" => Error::http(
            401,
            with_description(
                format!("Meoo {action}失败：客户端不被接受（invalid_client）"),
                &description,
            ),
        )
        .with_code("meoo_auth"),
        "invalid_scope" => Error::http(
            403,
            with_description(
                format!("Meoo {action}失败：请求的授权范围被拒绝（invalid_scope），请重新发起网页授权并同意全部权限"),
                &description,
            ),
        )
        .with_code("meoo_forbidden"),
        "access_denied" => Error::http(
            403,
            with_description(
                format!("Meoo {action}失败：授权被拒绝（access_denied）"),
                &description,
            ),
        )
        .with_code("meoo_forbidden"),
        _ => {
            let http_status = if (400..500).contains(&status) { status } else { 502 };
            let label = if code.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("{code}（HTTP {status}）")
            };
            Error::http(
                http_status,
                with_description(format!("Meoo {action}失败：{label}"), &description),
            )
            .with_code("meoo_upstream")
        }
    }
}

pub fn token_call(form: &str, action: &str) -> Result<TokenSet> {
    let url = format!("{}{}", endpoints::BASE, endpoints::OAUTH_TOKEN_PATH);
    let headers = json!({
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    });
    let response = http::open_raw_timeout(
        "POST",
        &url,
        headers,
        Some(form.as_bytes()),
        TOKEN_TIMEOUT_MS,
    )?;
    let status = response.status;
    let bytes = response.bytes(TOKEN_LIMIT)?;
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        return Err(token_error(status, &body, action));
    }
    parse_token(&body)
}

/// 访问令牌到期时间（毫秒时间戳；缺失按 0 = 已到期处理）。
pub fn expires_at(secret: &Value) -> i64 {
    match secret.get("expiresAt") {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

pub fn expiring_within(secret: &Value, now: i64, lead_ms: i64) -> bool {
    if !account::is_oauth(secret) {
        return false;
    }
    let expires = expires_at(secret);
    expires <= 0 || expires <= now.saturating_add(lead_ms.max(0))
}

/// 用换码 / 续期得到的 Token 构造全新的 OAuth 账号 secret。
pub fn new_secret(token: &TokenSet, now: i64) -> Value {
    json!({
        "authType": "oauth",
        "accessToken": token.access,
        "refreshToken": token.refresh,
        "expiresAt": now.saturating_add(token.expires_in.saturating_mul(1000)),
        "scope": token.scope,
        "openid": token.openid,
        "tenantId": token.tenant,
        "tokenTail": account::tail(&token.access),
        "source": "browser",
    })
}

/// 续期后把新 Token 合并回旧 secret（保留 name / userId / projectUrlId 等）。
pub fn merge_refreshed(before: &Value, token: &TokenSet, now: i64) -> Result<Value> {
    let old_openid = account::text(before, &["openid"]);
    if !old_openid.is_empty() && !token.openid.is_empty() && old_openid != token.openid {
        return Err(Error::http(
            409,
            "Meoo 续期响应属于另一个账号（openid 变化），未保存新凭据，请重新进行网页授权登录",
        )
        .with_code("meoo_identity_changed"));
    }
    let old_tenant = account::text(before, &["tenantId", "tenant_id"]);
    if !old_tenant.is_empty() && !token.tenant.is_empty() && old_tenant != token.tenant {
        return Err(Error::http(
            409,
            "Meoo 续期响应属于另一个租户（tenant_id 变化），未保存新凭据，请重新进行网页授权登录",
        )
        .with_code("meoo_identity_changed"));
    }
    let mut next = before.clone();
    next["authType"] = json!("oauth");
    next["accessToken"] = json!(token.access);
    next["refreshToken"] = json!(token.refresh);
    next["expiresAt"] = json!(now.saturating_add(token.expires_in.saturating_mul(1000)));
    if !token.scope.is_empty() {
        next["scope"] = json!(token.scope);
    }
    if !token.openid.is_empty() {
        next["openid"] = json!(token.openid);
    }
    if !token.tenant.is_empty() {
        next["tenantId"] = json!(token.tenant);
    }
    next["tokenTail"] = json!(account::tail(&token.access));
    if next.get("access_token").is_some() {
        next["access_token"] = json!(token.access);
    }
    if next.get("refresh_token").is_some() {
        next["refresh_token"] = json!(token.refresh);
    }
    if next.get("expires_at").is_some() {
        next["expires_at"] = next["expiresAt"].clone();
    }
    Ok(next)
}

fn refresh_unsupported() -> Error {
    Error::http(
        400,
        "Meoo API Key 不支持自动续期，请到 meoo.com → 设置 → API 密钥 重新生成后更新账号",
    )
    .with_code("refresh_unsupported")
}

fn save(before: &Value, after: &Value) -> Result<bool> {
    // 更新后的公开视图里不能再出现任何凭据明文。
    let value = sdk::host(
        "account.update",
        json!({ "expect": before, "secret": after, "public": account::view(after) }),
    )?;
    Ok(value["updated"] == true)
}

/// 锁内续期（`force = false` 时若已被其他调用续期则直接复用新令牌）。
fn refresh_locked(initial: &Value, force: bool) -> Result<String> {
    let _lock = AccountLock::acquire()?;
    let current = account::current()?;
    if current["identity"] != initial["identity"] || current["id"] != initial["id"] {
        return Err(Error::http(409, "Meoo 账号已切换，未续期")
            .with_code("account_changed"));
    }
    let secret = current["secret"].clone();
    if !account::is_oauth(&secret) {
        return Err(Error::http(409, "Meoo 账号登录方式已变化，未续期")
            .with_code("account_changed"));
    }
    let now = now()?;
    let expires = expires_at(&secret);
    if !force && expires > now.saturating_add(REFRESH_LEAD_MS) {
        // 其他调用已完成续期（或本来就不该续期）。
        return account::bearer(&secret);
    }
    if !force && secret != initial["secret"] && expires > now {
        return account::bearer(&secret);
    }
    let refresh_token = account::text(&secret, &["refreshToken", "refresh_token"]);
    if refresh_token.is_empty() {
        return Err(Error::http(
            401,
            "Meoo 网页授权账号缺少刷新令牌，请重新进行网页授权登录",
        )
        .with_code("meoo_auth"));
    }
    // 刷新令牌每次使用都会轮换，旧值重放会吊销 Token Family：
    // 先记账占用，确保同一刷新令牌只提交一次；保存成功后才清除记录。
    let reservation = sdk::refresh_guard::Reservation::acquire(REFRESH_GUARD_KEY, &refresh_token)?;
    let token = token_call(&refresh_form(&refresh_token), "续期")?;
    let next = merge_refreshed(&secret, &token, now)?;
    if !save(&secret, &next)? {
        // 保存时账号已被其他操作更新：若最新 secret 已是新令牌则视为成功。
        let latest = account::current()?;
        let latest_access = account::text(&latest["secret"], &["accessToken"]);
        if !latest_access.is_empty() && latest_access == token.access {
            reservation.complete()?;
            return Ok(token.access);
        }
        return Err(Error::http(409, "Meoo 账号已变化，续期结果未保存，请重试"));
    }
    reservation.complete()?;
    Ok(token.access)
}

/// 只对 OAuth 账号生效：临近过期时续期，其余直接返回。
pub fn ensure_fresh(record: &Value) -> Result<()> {
    let secret = &record["secret"];
    if !account::is_oauth(secret) {
        return Ok(());
    }
    let now = now()?;
    if !expiring_within(secret, now, REFRESH_LEAD_MS) {
        return Ok(());
    }
    refresh_locked(record, false)?;
    Ok(())
}

/// `token.ensure` / `token.refresh` 的统一入口：返回可直接放进 Authorization 的 Bearer 值。
pub fn ensure_bearer(params: &Value, force: bool) -> Result<String> {
    let record = account::current()?;
    let secret = &record["secret"];
    if !account::is_oauth(secret) {
        if force {
            return Err(refresh_unsupported());
        }
        return account::bearer(secret);
    }
    let lead = sdk::expiring_lead(params, REFRESH_LEAD_MS);
    let now = now()?;
    if !force && !expiring_within(secret, now, lead) {
        return account::bearer(secret);
    }
    refresh_locked(&record, force)
}

/// `token.expiring`：没有 OAuth 账号或尚未到期返回 false。
pub fn expiring(params: &Value) -> bool {
    let Ok(record) = sdk::account() else {
        return false;
    };
    let secret = &record["secret"];
    if !account::is_oauth(secret) {
        return false;
    }
    let lead = sdk::expiring_lead(params, REFRESH_LEAD_MS);
    expiring_within(secret, sdk::now(), lead)
}

// ── 网页授权登录（跳转回调）──────────────────────────────────

fn parsed(raw: &str) -> Result<Url> {
    if raw.is_empty()
        || raw.len() > 32 * 1024
        || raw
            .bytes()
            .any(|byte| byte <= b' ' || byte == 127 || byte == b'\\')
    {
        return Err(Error::http(400, "Meoo 回调地址格式无效"));
    }
    let url = Url::parse(raw).map_err(|_| Error::http(400, "Meoo 回调地址格式无效"))?;
    let authority = raw
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::http(400, "Meoo 回调地址不能包含用户信息或片段"));
    }
    Ok(url)
}

/// 只从宿主可信根参数读 `callback_url`（绝不读表单里的同名字段），
/// 拼上与官方 CLI 相同的回调路径 `/oauth/callback` 作为 `redirect_uri`。
fn redirect_uri(params: &Value) -> Result<String> {
    let mut url = parsed(params["callback_url"].as_str().unwrap_or(""))?;
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || url.port().is_none_or(|port| port == 0)
        || url.query().is_some()
    {
        return Err(Error::http(503, "主程序未提供可信的本机回调地址"));
    }
    url.set_path(endpoints::OAUTH_CALLBACK_PATH);
    Ok(url.to_string())
}

pub fn start(params: &Value) -> Result<Value> {
    let flow = crate::login::flow(params)?;
    let payload = &params["payload"];
    if payload
        .get("methodIndex")
        .and_then(Value::as_u64)
        .is_some_and(|index| index != 0)
    {
        return Err(Error::http(400, "Meoo 网页授权登录方式无效"));
    }
    let (name, project_input) = crate::login::login_fields(payload)?;
    let locale = payload["locale"].as_str().unwrap_or("zh-CN").to_string();
    let redirect = redirect_uri(params)?;
    let verifier = pkce_verifier()?;
    let challenge = pkce_challenge(&verifier);
    let created = now()?;
    let snap = crate::login::prepare_idle()?;
    let url = authorize_url(&redirect, &flow, &challenge);
    crate::login::put(
        &snap,
        json!({
            "phase": "pending", "created_at": created, "flow": flow, "verifier": verifier,
            "redirect_uri": redirect, "name": name, "project_url_id": project_input, "locale": locale
        }),
        TTL,
    )?;
    Ok(json!({
        "flow": flow, "url": url, "poll_interval_ms": 0,
        "instructions": "请在打开的 Meoo 授权页完成登录并同意授权；授权后会自动跳回本机完成添加。远程访问面板或无法自动跳回时，请复制登录后地址栏里的完整回调地址，粘贴到回调输入框提交。",
        "external_browser": false, "allowed_hosts": [],
        "login_ui": { "browserMode": "choice", "manualCallback": true, "callbackInput": "url",
            "captureCallback": true, "cookieCapture": null, "loopbackTargets": [redirect] }
    }))
}

struct CallbackCode {
    code: String,
    denied: bool,
    reason: String,
}

fn callback_code(params: &Value, state: &Value) -> Result<CallbackCode> {
    let raw = params["url"].as_str().unwrap_or("");
    let url = parsed(raw)?;
    let expected = parsed(state["redirect_uri"].as_str().unwrap_or(""))?;
    if url.scheme() != expected.scheme()
        || url.host_str() != expected.host_str()
        || url.port_or_known_default() != expected.port_or_known_default()
        || url.path() != expected.path()
        || url.path() != endpoints::OAUTH_CALLBACK_PATH
        || raw.split('?').next() != Some(expected.as_str())
    {
        return Err(Error::http(400, "Meoo 回调不属于本次本机接收地址"));
    }
    let pairs: Vec<_> = url.query_pairs().collect();
    let flow = crate::login::flow(params)?;
    let states: Vec<_> = pairs.iter().filter(|(key, _)| key == "state").collect();
    if states.len() != 1
        || states[0].1 != flow.as_str()
        || state["flow"].as_str() != Some(flow.as_str())
    {
        return Err(Error::http(400, "Meoo 回调与本次授权不匹配"));
    }
    let errors: Vec<_> = pairs.iter().filter(|(key, _)| key == "error").collect();
    let codes: Vec<_> = pairs.iter().filter(|(key, _)| key == "code").collect();
    if !errors.is_empty() {
        if errors.len() != 1
            || errors[0].1.trim().is_empty()
            || errors[0].1.len() > 512
            || errors[0].1.chars().any(char::is_control)
        {
            return Err(Error::http(400, "Meoo 回调错误参数无效"));
        }
        let description = pairs
            .iter()
            .find(|(key, _)| key == "error_description")
            .map(|(_, value)| client::clean_text(value, 200))
            .unwrap_or_default();
        let reason = if description.is_empty() {
            errors[0].1.to_string()
        } else {
            format!("{}：{description}", errors[0].1)
        };
        // 官方拒绝优先于同时回显的旧 code；只结束原流程，绝不兑换任何材料。
        return Ok(CallbackCode {
            code: String::new(),
            denied: true,
            reason,
        });
    }
    if codes.len() != 1
        || codes[0].1.is_empty()
        || codes[0].1.len() > 8192
        || codes[0].1.chars().any(char::is_control)
        || codes[0].1.trim() != codes[0].1.as_ref()
        || pairs.iter().any(|(key, _)| key == "authorization_code")
    {
        return Err(Error::http(400, "Meoo 回调必须包含唯一有效授权码"));
    }
    if params["code"]
        .as_str()
        .is_some_and(|code| !code.is_empty() && code != codes[0].1.as_ref())
    {
        return Err(Error::http(400, "Meoo 回调授权码与请求不一致"));
    }
    Ok(CallbackCode {
        code: codes[0].1.to_string(),
        denied: false,
        reason: String::new(),
    })
}

/// 用新换到的 OAuth 访问令牌探测 Agent OpenAPI 是否能通过 scope 校验。
///
/// 官方 CLI 公开客户端只批了 `cli.compat`；若 Meoo 不允许该令牌调用
/// `/open/v1/projects/{id}/agent/*`（需要 agent.run / agent.read），
/// 在登录阶段就明确告知，避免保存一个“能登录却不能对话”的账号。
fn probe_agent_scope(access: &str, project: &str) -> Result<()> {
    let path = endpoints::capabilities_path(project);
    match client::get_data(access, "", "GET", &path, None, "检查 Meoo 授权范围", 20_000) {
        Ok(_) => Ok(()),
        Err(error) => {
            let lower = error.message.to_ascii_lowercase();
            if error.status == Some(403) && (lower.contains("scope") || lower.contains("授权范围")) {
                return Err(Error::http(
                    403,
                    "Meoo 官方 CLI 公开客户端目前只被允许申请 cli.compat 权限，授权拿到的令牌不能调用 Agent 对话（需要 agent.run / agent.read）。请改用「Meoo 网页设备授权登录」或 API Key。",
                )
                .with_code("meoo_scope_limited"));
            }
            // 其它错误（限流、网络抖动、项目暂不可用）不阻断登录，留给后续调用报错。
            Ok(())
        }
    }
}

fn exchange_and_build(state: &Value, code: &str) -> Result<Value> {
    let verifier = state["verifier"]
        .as_str()
        .filter(|value| {
            (43..=128).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(|| Error::http(400, "Meoo 授权材料已失效，请重新发起"))?;
    let redirect_uri = state["redirect_uri"].as_str().unwrap_or("");
    if redirect_uri.is_empty() {
        return Err(Error::http(400, "Meoo 授权回调地址已失效，请重新发起"));
    }
    let token = token_call(&exchange_form(code, redirect_uri, verifier), "换码")?;
    let now = now()?;
    let mut secret = new_secret(&token, now);
    // 用访问令牌走官方 CLI 兼容身份接口确认账号（与 CLI 用 OAuth 令牌发请求的指纹一致）。
    let ident = client::get_data(
        &token.access,
        "",
        "GET",
        endpoints::IDENTITY_PATH,
        None,
        "读取账号身份",
        20_000,
    )?;
    let user_id = account::scalar(&ident, &["user_id", "userId", "uid", "open_id", "id"]);
    if user_id.is_empty() {
        return Err(Error::http(
            502,
            "Meoo 授权通过但身份接口没有返回 user_id，可能上游响应形态已变化",
        ));
    }
    let identity_name = account::text(&ident, &["name", "nickname", "username"]);
    let identity_project = account::scalar(&ident, &["project_url_id", "projectUrlId"]);
    let explicit = state["project_url_id"].as_str().unwrap_or("");
    let project_url_id = project::resolve(&token.access, explicit, &identity_project)?;
    probe_agent_scope(&token.access, &project_url_id)?;
    let mut name = state["name"]
        .as_str()
        .map(|name| account::clean(name, 80))
        .unwrap_or_default();
    if name.contains(&token.access) || name.contains(&token.refresh) {
        name.clear();
    }
    if name.is_empty() {
        name = account::clean(&identity_name, 80);
    }
    if name.is_empty() {
        name = format!("Meoo {}", account::tail(&token.access));
    }
    secret["userId"] = json!(user_id);
    secret["name"] = json!(name);
    secret["projectUrlId"] = json!(project_url_id);
    Ok(json!({
        "identity": account::identity(&secret),
        "public": account::view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

pub fn callback(params: &Value) -> Result<Value> {
    let flow = crate::login::flow(params)?;
    let snap = crate::login::snapshot()?;
    let started = now()?;
    if !crate::login::active(&snap, started) {
        if !snap.value.is_null() {
            let _ = crate::login::clear(&snap);
        }
        return Ok(json!({ "state": "failed", "message": "Meoo 登录已过期或取消" }));
    }
    match snap.value["phase"].as_str() {
        Some("pending") => {}
        Some("exchanging") => {
            return Err(Error::http(409, "Meoo 授权正在处理，请勿重复提交"));
        }
        Some("device" | "claiming") => {
            return Err(Error::http(400, "当前 Meoo 登录不是浏览器回调授权方式"));
        }
        _ => {
            let _ = crate::login::clear(&snap);
            return Ok(json!({ "state": "failed", "message": "Meoo 登录已过期或取消" }));
        }
    }
    if snap.value["flow"].as_str() != Some(flow.as_str()) {
        return Err(Error::http(400, "Meoo 回调与本次授权不匹配"));
    }
    let received = match callback_code(params, &snap.value) {
        Ok(received) => received,
        Err(error) => {
            return Ok(json!({ "state": "pending", "retryable": true, "hint": error.message }));
        }
    };
    if received.denied {
        let _ = crate::login::clear(&snap);
        return Ok(json!({
            "state": "failed",
            "message": format!("Meoo 授权未完成：{}", received.reason)
        }));
    }
    let attempt = client::uuid_v4()?;
    let created = snap.value["created_at"].as_i64().unwrap_or(started);
    let remaining = created
        .saturating_add(TTL)
        .saturating_sub(started)
        .max(1000);
    // verifier 只留在本次调用栈内；提交前从 flow 状态移除，防止重复换码。
    crate::login::put(
        &snap,
        json!({
            "phase": "exchanging", "created_at": created, "flow": flow, "attempt": attempt,
            "name": snap.value["name"], "project_url_id": snap.value["project_url_id"],
            "locale": snap.value["locale"]
        }),
        remaining,
    )?;
    let result = exchange_and_build(&snap.value, &received.code);
    let current = crate::login::snapshot()?;
    if !crate::login::active(&current, now()?)
        || current.value["phase"].as_str() != Some("exchanging")
        || current.value["attempt"].as_str() != Some(attempt.as_str())
    {
        return Err(Error::http(409, "Meoo 登录已取消或过期，未保存迟到的账号"));
    }
    let _ = crate::login::clear(&current);
    match result {
        Ok(account) => Ok(sdk::login::done(account)),
        Err(error) => Ok(json!({ "state": "failed", "message": error.message })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        // base64url(32 字节) 无填充固定为 43 个 URL 安全字符。
        let sample = URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert_eq!(sample.len(), 43);
        assert!(sample.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    #[test]
    fn builds_cli_shaped_authorize_url() {
        let url = authorize_url(
            "http://127.0.0.1:53682/oauth/callback",
            "flow_abc-1",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        );
        assert!(url.starts_with("https://meoo.com/oauth/authorize?client_id=meoo_app_tdWlRbpvAxN1EjmZ8XICxdTh&"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A53682%2Foauth%2Fcallback"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("scope=cli.compat&"));
        assert!(!url.contains("agent."));
        assert!(url.contains("state=flow_abc-1"));
        assert!(url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn encodes_form_bodies() {
        let form = exchange_form("code/1+2", "http://127.0.0.1:5100/oauth/callback", "v-1");
        assert_eq!(
            form,
            "grant_type=authorization_code&client_id=meoo_app_tdWlRbpvAxN1EjmZ8XICxdTh&code=code%2F1%2B2&redirect_uri=http%3A%2F%2F127.0.0.1%3A5100%2Foauth%2Fcallback&code_verifier=v-1"
        );
        assert_eq!(
            refresh_form("rt_1"),
            "grant_type=refresh_token&client_id=meoo_app_tdWlRbpvAxN1EjmZ8XICxdTh&refresh_token=rt_1"
        );
    }

    #[test]
    fn validates_token_responses() {
        let good = json!({
            "access_token": "at_1", "refresh_token": "rt_1", "token_type": "Bearer",
            "expires_in": 3600, "scope": "cli.compat", "openid": "oid_1", "tenant_id": "t_1"
        });
        let parsed = parse_token(&good).unwrap();
        assert_eq!(parsed.access, "at_1");
        assert_eq!(parsed.expires_in, 3600);
        assert_eq!(parsed.openid, "oid_1");
        assert_eq!(parsed.tenant, "t_1");
        assert!(parse_token(&json!({ "access_token": "x" })).is_err());
        let mut wrong = good.clone();
        wrong["token_type"] = json!("MAC");
        assert!(parse_token(&wrong).is_err());
        let mut bad_expiry = good.clone();
        bad_expiry["expires_in"] = json!(0);
        assert!(parse_token(&bad_expiry).is_err());
        let string_expiry = json!({
            "access_token": "at", "refresh_token": "rt", "token_type": "bearer", "expires_in": "1800"
        });
        assert_eq!(parse_token(&string_expiry).unwrap().expires_in, 1800);
    }

    #[test]
    fn maps_token_errors() {
        let error = token_error(400, &json!({ "error": "invalid_grant", "error_description": "code expired" }), "换码");
        assert_eq!(error.status, Some(401));
        assert_eq!(error.code.as_deref(), Some("meoo_auth"));
        assert!(error.message.contains("code expired"));
        let error = token_error(400, &json!({ "error": "invalid_scope" }), "换码");
        assert_eq!(error.status, Some(403));
        let error = token_error(503, &Value::Null, "换码");
        assert_eq!(error.status, Some(502));
    }

    #[test]
    fn builds_and_merges_oauth_secrets() {
        let token = TokenSet {
            access: "at_1234567890".into(),
            refresh: "rt_1".into(),
            expires_in: 3600,
            scope: "cli.compat".into(),
            openid: "oid".into(),
            tenant: "tenant".into(),
        };
        let secret = new_secret(&token, 1_000);
        assert_eq!(secret["expiresAt"], 3_601_000);
        assert_eq!(secret["tokenTail"], "7890");
        assert_eq!(account::identity(&secret), "oid");

        let mut before = secret.clone();
        before["name"] = json!("我的账号");
        before["projectUrlId"] = json!("demo-app");
        before["userId"] = json!("u_9");
        let rotated = TokenSet {
            access: "at_new".into(),
            refresh: "rt_2".into(),
            expires_in: 3600,
            scope: "cli.compat".into(),
            openid: "oid".into(),
            tenant: "tenant".into(),
        };
        let merged = merge_refreshed(&before, &rotated, 5_000).unwrap();
        assert_eq!(merged["name"], "我的账号");
        assert_eq!(merged["projectUrlId"], "demo-app");
        assert_eq!(merged["refreshToken"], "rt_2");
        assert_eq!(merged["expiresAt"], 3_605_000);

        let mut other = rotated.clone();
        other.openid = "oid_other".into();
        let error = merge_refreshed(&before, &other, 5_000).unwrap_err();
        assert_eq!(error.status, Some(409));
    }

    #[test]
    fn detects_expiry() {
        let secret = json!({ "authType": "oauth", "accessToken": "a", "expiresAt": 10_000 });
        assert!(expiring_within(&secret, 6_000, 5_000));
        assert!(!expiring_within(&secret, 2_000, 5_000));
        assert!(!expiring_within(&json!({ "apiKey": "meoo_ak_x" }), 9_999_999, 5_000));
        assert!(expiring_within(&json!({ "authType": "oauth" }), 2_000, 0));
    }

    #[test]
    fn parses_callback_urls() {
        let state = json!({
            "flow": "flow_1",
            "redirect_uri": "http://127.0.0.1:53682/oauth/callback"
        });
        let ok = callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:53682/oauth/callback?code=abc123&state=flow_1"
            }),
            &state,
        )
        .unwrap();
        assert!(!ok.denied);
        assert_eq!(ok.code, "abc123");

        let denied = callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:53682/oauth/callback?error=access_denied&error_description=user%20canceled&state=flow_1"
            }),
            &state,
        )
        .unwrap();
        assert!(denied.denied);
        assert!(denied.reason.contains("access_denied"));
        assert!(denied.reason.contains("user canceled"));

        // state 不一致
        assert!(callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:53682/oauth/callback?code=abc&state=other"
            }),
            &state,
        )
        .is_err());
        // 端口不同 / 路径不同 / 带 userinfo
        assert!(callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:9999/oauth/callback?code=abc&state=flow_1"
            }),
            &state,
        )
        .is_err());
        assert!(callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:53682/other/path?code=abc&state=flow_1"
            }),
            &state,
        )
        .is_err());
        assert!(callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://user@127.0.0.1:53682/oauth/callback?code=abc&state=flow_1"
            }),
            &state,
        )
        .is_err());
        // 缺 code
        assert!(callback_code(
            &json!({
                "flow": "flow_1",
                "url": "http://127.0.0.1:53682/oauth/callback?state=flow_1"
            }),
            &state,
        )
        .is_err());
    }
}