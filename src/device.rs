//! Meoo 网页设备授权登录与「用网页 Cookie 换个人 API Key」。
//!
//! 设备授权（外置浏览器，无需回调地址）：
//! 1. `POST /api/v1/cli/auth/session`（`X-Meoo-Client: cli`，body `{}`）→ `data.sessionId`
//! 2. 浏览器打开 `https://meoo.com/cli/login?session_id=<sessionId>`，登录并确认授权
//! 3. 宿主按 `poll_interval_ms` 轮询 `login.poll` → `GET /api/v1/cli/auth/session/<sessionId>`
//!    → `data.status`：pending / approved（带个人 `apiKey`、userId、username）/ denied / expired
//! 4. approved 后用 `account::normalize` 走与 API Key 表单相同的在线校验与项目解析，再
//!    `sdk::login::done` 交回宿主。
//!
//! 网页 Cookie 登录（宿主内嵌官方登录窗口，`weblogin.rs`）：
//! - 宿主捕获 meoo.com 的网页 Cookie 后，本模块复用原网页 `/cli/login` 的两步：
//!   `POST /api/v1/cli/auth/approve`（带 Cookie、Origin、Referer）批准一个新会话，再轮询
//!   `GET /api/v1/cli/auth/session/<sessionId>` 取回个人 `meoo_ak_` API Key；
//! - 这样账号同时拥有 API Key（对话）和网页 Cookie（每日签到），不再需要手工复制 Cookie。

use agent2api_wasm_sdk::{
    self as sdk, http,
    json,
    state::Snapshot,
    Error, Result, Value,
};

use crate::{account, client, endpoints, login, oauth};

/// 设备授权会话有效期（与社区实现一致：10 分钟）。
pub const TTL: i64 = 10 * 60 * 1000;
const REQUEST_TIMEOUT_MS: u64 = 15_000;

fn headers(json_body: bool) -> Result<Value> {
    let mut headers = json!({
        "Accept": "application/json",
        "X-Meoo-Client": "cli",
        "X-Meoo-CLI-Version": endpoints::CLI_VERSION,
        "X-Meoo-Request-Id": format!("cli_req_{}", client::uuid_v4()?),
    });
    if json_body {
        headers["Content-Type"] = json!("application/json");
    }
    Ok(headers)
}

fn read_reply(response: http::Response) -> Result<client::HttpReply> {
    let status = response.status;
    let bytes = response.bytes(client::JSON_LIMIT)?;
    Ok(client::HttpReply::from_bytes(status, &bytes))
}

pub(crate) fn create_session() -> Result<String> {
    let url = format!("{}{}", endpoints::BASE, endpoints::DEVICE_SESSION_PATH);
    let response = http::open_timeout(
        "POST",
        &url,
        headers(true)?,
        Some(&json!({})),
        REQUEST_TIMEOUT_MS,
    )?;
    let reply = read_reply(response)?;
    if !reply.is_success() {
        return Err(client::api_error(&reply, "创建 Meoo 网页授权会话"));
    }
    let data = client::envelope_data(&reply.body);
    let session_id = account::scalar(&data, &["sessionId", "session_id"]);
    if session_id.is_empty()
        || session_id.len() > 128
        || !session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::http(502, "Meoo 网页授权响应缺少有效的 sessionId"));
    }
    Ok(session_id)
}

enum Status {
    Pending,
    Approved { api_key: String },
    Denied,
    Expired,
}

fn fetch_status(session_id: &str) -> Result<Status> {
    let url = format!(
        "{}{}/{}",
        endpoints::BASE,
        endpoints::DEVICE_SESSION_PATH,
        endpoints::encode_segment(session_id)
    );
    let response = http::open_timeout("GET", &url, headers(false)?, None, REQUEST_TIMEOUT_MS)?;
    let reply = read_reply(response)?;
    if !reply.is_success() {
        return Err(client::api_error(&reply, "查询 Meoo 网页授权状态"));
    }
    let data = client::envelope_data(&reply.body);
    let status = account::text(&data, &["status"]);
    match status.as_str() {
        "" | "pending" => Ok(Status::Pending),
        "approved" => {
            let api_key = account::text(&data, &["apiKey", "api_key"]);
            if !api_key.starts_with("meoo_ak_")
                || api_key.len() > 512
                || !api_key.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(Error::http(502, "Meoo 授权通过但未返回有效的个人 API Key"));
            }
            Ok(Status::Approved { api_key })
        }
        "denied" => Ok(Status::Denied),
        "expired" => Ok(Status::Expired),
        other => Err(Error::http(
            502,
            format!("Meoo 网页授权返回未知状态：{}", client::clean_text(other, 40)),
        )),
    }
}

/// 用网页 Cookie 调用原 `/cli/login` 页面的批准接口 `POST /api/v1/cli/auth/approve`。
fn approve_session(session_id: &str, cookie: &str, tenant_id: &str) -> Result<()> {
    let url = format!("{}{}", endpoints::BASE, endpoints::DEVICE_APPROVE_PATH);
    let mut headers = json!({
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Cookie": cookie,
        "Origin": endpoints::BASE,
        "Referer": format!(
            "{}/cli/login?session_id={}",
            endpoints::BASE,
            endpoints::encode_segment(session_id)
        ),
        "User-Agent": endpoints::WEB_UA,
    });
    if !tenant_id.is_empty() {
        headers["X-Tenant-Id"] = json!(tenant_id);
    }
    // 与网页 `/cli/login` 提交的默认字段一致（keyName / keyDescription，不设过期时间）。
    let body = json!({
        "sessionId": session_id,
        "keyName": "CLI 自动登录",
        "keyDescription": "通过浏览器授权自动创建（Agent2API 网页登录）",
    });
    let response = http::open_timeout(
        "POST",
        &url,
        headers,
        Some(&body),
        REQUEST_TIMEOUT_MS,
    )?;
    let reply = read_reply(response)?;
    if client::web_need_login(reply.status, &reply.body) {
        return Err(Error::http(
            401,
            "Meoo 网页登录状态已失效（NEED_LOGIN），请重新发起「Meoo 网页登录」",
        )
        .with_code("meoo_auth"));
    }
    if !reply.is_success() {
        return Err(client::api_error(&reply, "批准 Meoo CLI 登录"));
    }
    Ok(())
}

/// 网页登录账号用 Cookie 自动批准一个新 CLI 授权会话并取回个人 `meoo_ak_` API Key，
/// 让同一个账号同时具备对话用的 API Key 与签到用的网页 Cookie。
pub(crate) fn mint_api_key(cookie: &str, tenant_id: &str) -> Result<String> {
    let session_id = create_session()?;
    approve_session(&session_id, cookie, tenant_id)?;
    for attempt in 0..6 {
        match fetch_status(&session_id)? {
            Status::Approved { api_key } => return Ok(api_key),
            Status::Pending => {
                if attempt < 5 {
                    let _ = sdk::sleep(400);
                }
            }
            Status::Denied => {
                return Err(Error::http(
                    502,
                    "Meoo 批准授权被拒绝，未能创建个人 API Key，请重新发起「Meoo 网页登录」",
                ))
            }
            Status::Expired => {
                return Err(Error::http(
                    502,
                    "Meoo 授权会话已过期，请重新发起「Meoo 网页登录」",
                ))
            }
        }
    }
    Err(Error::http(
        502,
        "Meoo 已批准网页授权，但暂未取回个人 API Key：请稍后重试「Meoo 网页登录」，或改用 API Key 登录",
    ))
}

pub fn start(params: &Value) -> Result<Value> {
    let flow = login::flow(params)?;
    let payload = &params["payload"];
    let locale = payload["locale"].as_str().unwrap_or("zh-CN").to_string();
    let (name, project_input) = login::login_fields(payload)?;
    let snap = login::prepare_idle()?;
    let session_id = create_session()?;
    let created = oauth::now()?;
    login::put(
        &snap,
        json!({
            "phase": "device", "created_at": created, "flow": flow, "session_id": session_id,
            "name": name, "project_url_id": project_input, "locale": locale
        }),
        TTL,
    )?;
    Ok(json!({
        "flow": flow,
        "url": format!(
            "{}/cli/login?session_id={}",
            endpoints::BASE,
            endpoints::encode_segment(&session_id)
        ),
        "poll_interval_ms": 2000,
        "instructions": "请用浏览器打开 Meoo 授权页并确认授权，面板会自动检测并添加账号；授权后生成个人 API Key（meoo_ak_）供本插件使用。",
        "external_browser": false,
        "allowed_hosts": ["meoo.com"],
        "login_ui": { "browserMode": "choice", "manualCallback": false, "callbackInput": "url",
            "captureCallback": false, "cookieCapture": null, "loopbackTargets": [] }
    }))
}

fn claim(snap: Snapshot, flow: &str, api_key: &str) -> Result<Value> {
    let now = oauth::now()?;
    let attempt = client::uuid_v4()?;
    let created = snap.value["created_at"].as_i64().unwrap_or(now);
    let remaining = created
        .saturating_add(TTL)
        .saturating_sub(now)
        .max(1000);
    login::put(
        &snap,
        json!({
            "phase": "claiming", "created_at": created, "flow": flow, "attempt": attempt,
            "locale": snap.value["locale"], "name": snap.value["name"],
            "project_url_id": snap.value["project_url_id"]
        }),
        remaining,
    )?;
    let result = account::normalize(&json!({
        "source": { "kind": "manual", "payload": {
            "apiKey": api_key,
            "name": snap.value["name"].as_str().unwrap_or(""),
            "projectUrlId": snap.value["project_url_id"].as_str().unwrap_or(""),
            "methodIndex": 1
        }}
    }));
    let current = login::snapshot()?;
    if current.value["phase"].as_str() != Some("claiming")
        || current.value["attempt"].as_str() != Some(attempt.as_str())
    {
        return Err(Error::http(409, "Meoo 登录已取消或过期，未保存迟到的账号"));
    }
    let _ = login::clear(&current);
    match result {
        Ok(account) => Ok(sdk::login::done(account)),
        Err(error) => Ok(json!({ "state": "failed", "message": error.message })),
    }
}

pub fn poll(snap: Snapshot, flow: &str) -> Result<Value> {
    let session_id = snap.value["session_id"].as_str().unwrap_or("").to_string();
    if session_id.is_empty() {
        let _ = login::clear(&snap);
        return Ok(json!({ "state": "failed", "message": "Meoo 登录流程状态异常，请重新发起" }));
    }
    let status = match fetch_status(&session_id) {
        Ok(status) => status,
        Err(error) => {
            if matches!(error.status, Some(401 | 403 | 404 | 410)) {
                let _ = login::clear(&snap);
                return Ok(json!({
                    "state": "failed",
                    "message": format!("Meoo 网页授权会话已失效：{}", error.message)
                }));
            }
            // 网络抖动或上游 5xx：保持流程，等宿主下次轮询。
            return Ok(json!({ "state": "pending", "hint": "Meoo 授权服务暂时不可达，正在等待重试…" }));
        }
    };
    match status {
        Status::Pending => Ok(json!({ "state": "pending", "hint": "等待在 Meoo 授权页确认授权…" })),
        Status::Denied => {
            let _ = login::clear(&snap);
            Ok(json!({ "state": "failed", "message": "已在 Meoo 授权页拒绝授权，请重新发起" }))
        }
        Status::Expired => {
            let _ = login::clear(&snap);
            Ok(json!({ "state": "failed", "message": "Meoo 网页授权会话已过期，请重新发起" }))
        }
        Status::Approved { api_key } => claim(snap, flow, &api_key),
    }
}