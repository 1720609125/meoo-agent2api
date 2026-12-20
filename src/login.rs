//! 账号登录入口：`login.start` / `login.callback` / `login.poll` / `login.cancel`。
//!
//! - methodIndex 0：Meoo 网页登录（宿主内嵌官方登录窗口，自动捕获 meoo.com 网页 Cookie，
//!   再用 Cookie 自动批准 CLI 授权会话换取个人 `meoo_ak_` API Key；对话与每日签到都能用）。
//! - methodIndex 3：Meoo 网页设备授权登录（外置浏览器，仅发放 API Key，不含签到 Cookie），
//!   作为没有内嵌浏览器环境时的备用入口。
//!
//! 说明：官方 CLI 公开客户端的 OAuth 登录（PKCE + 本机回调）在 Meoo 侧只被批复
//! `cli.compat` scope，拿到的令牌无法调用 Agent OpenAPI（agent.run / agent.read），
//! 因此不再作为登录方式暴露；`oauth` 模块保留供换码 / 续期逻辑与后续拿到正式
//! OAuth Client 后启用。
//!
//! 凭据表单（API Key / 凭据导入）走 `login.forms.v1` → `account.normalize`，不经过这里。

use agent2api_wasm_sdk::{
    self as sdk, json,
    state::{self, Scope, Snapshot},
    Error, Result, Value,
};

use crate::{account, device, oauth, weblogin};

/// 宿主本次登录流程令牌：仅 `[A-Za-z0-9_-]`，长度 ≤ 256。
pub fn flow(params: &Value) -> Result<String> {
    params["flow"]
        .as_str()
        .filter(|flow| {
            !flow.is_empty()
                && flow.len() <= 256
                && flow
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .map(str::to_string)
        .ok_or_else(|| Error::http(503, "主程序未提供有效的 Meoo 登录流程"))
}

pub fn snapshot() -> Result<Snapshot> {
    state::get(Scope::Login, oauth::STATE_KEY, 1)
}

pub fn put(before: &Snapshot, value: Value, ttl: i64) -> Result<()> {
    if !state::compare_exchange(Scope::Login, oauth::STATE_KEY, 1, before.revision, value, ttl)? {
        return Err(Error::http(409, "Meoo 登录状态已变化，请勿重复提交"));
    }
    Ok(())
}

pub fn clear(before: &Snapshot) -> Result<()> {
    put(before, Value::Null, 1000)
}

pub fn active(snap: &Snapshot, now: i64) -> bool {
    if !snap.compatible {
        return false;
    }
    let created = snap.value["created_at"].as_i64().unwrap_or(0);
    let ttl = match snap.value["phase"].as_str() {
        Some("pending" | "exchanging") => oauth::TTL,
        Some("web") => weblogin::TTL_MS,
        Some("device" | "claiming") => device::TTL,
        _ => return false,
    };
    created > 0 && (0..ttl).contains(&now.saturating_sub(created))
}

/// 网页登录表单字段：备注名 + 可选项目 urlId。
pub fn login_fields(payload: &Value) -> Result<(String, String)> {
    let fields = payload.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let fields = fields
        .as_object()
        .ok_or_else(|| Error::http(400, "Meoo 登录字段必须是对象"))?;
    if fields.iter().any(|(key, value)| {
        !matches!(key.as_str(), "name" | "projectUrlId")
            || (!value.is_string() && !value.is_null())
    }) {
        return Err(Error::http(400, "Meoo 网页登录包含未申报字段"));
    }
    let name: String = fields
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(100)
        .collect();
    let project_raw = fields
        .get("projectUrlId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let project = account::clean_project_input(&project_raw)?;
    Ok((name, project))
}

/// 发起新登录前确认没有进行中的流程；过期残留会被清掉并返回新的快照。
pub fn prepare_idle() -> Result<Snapshot> {
    let snap = snapshot()?;
    if !snap.compatible {
        return Err(Error::http(409, "Meoo 登录状态版本不兼容，请重新发起"));
    }
    if snap.value.is_null() {
        return Ok(snap);
    }
    let now = oauth::now()?;
    if active(&snap, now) {
        return Err(Error::http(409, "已有进行中的 Meoo 登录流程，请取消后重新发起"));
    }
    clear(&snap)?;
    snapshot()
}

pub fn start(params: &Value) -> Result<Value> {
    if let Some(hint) = params["method"].as_str() {
        if !matches!(hint, "" | "browser" | "oauth") {
            return Err(Error::http(400, "Meoo 登录方式无效"));
        }
    }
    match params["payload"].get("methodIndex").and_then(Value::as_u64) {
        Some(0) | None => weblogin::start(params),
        Some(3) => device::start(params),
        Some(1 | 2) => Err(Error::http(400, "Meoo API Key 请通过账号表单提交")),
        Some(_) => Err(Error::http(400, "Meoo 登录方式已变化，请重新选择")),
    }
}

/// 网页登录（methodIndex 0）由宿主内嵌浏览器捕获 Cookie 后回调这里；
/// 设备授权方式无需回调地址，保留占位失败提示。
pub fn callback(params: &Value) -> Result<Value> {
    if params["flow"]
        .as_str()
        .is_some_and(|flow| flow.starts_with("cookie_login_"))
    {
        return weblogin::callback(params);
    }
    let snap = snapshot()?;
    if snap.compatible && snap.value["phase"].as_str() == Some("web") {
        return weblogin::callback(params);
    }
    Ok(json!({ "state": "failed", "message": "Meoo 当前登录方式无需回调地址，请重新发起网页登录" }))
}

pub fn poll(params: &Value) -> Result<Value> {
    let flow = flow(params)?;
    if flow.starts_with("cookie_login_") {
        return weblogin::poll(&flow);
    }
    let snap = snapshot()?;
    if !snap.compatible || snap.value.is_null() {
        return Ok(json!({ "state": "failed", "message": "Meoo 登录已取消或过期，请重新发起" }));
    }
    if snap.value["flow"] != flow.as_str() {
        return Err(Error::http(409, "Meoo 登录流程不匹配，请重新发起"));
    }
    let now = oauth::now()?;
    if !active(&snap, now) {
        let _ = clear(&snap);
        return Ok(json!({ "state": "failed", "message": "Meoo 登录已过期或取消，请重新发起" }));
    }
    match snap.value["phase"].as_str() {
        Some("web") => weblogin::poll(&flow),
        Some("device") => device::poll(snap, &flow),
        Some("exchanging") | Some("claiming") => {
            Ok(json!({ "state": "pending", "hint": "正在完成 Meoo 授权，请稍候…" }))
        }
        Some("pending") => Ok(json!({
            "state": "pending",
            "hint": "请在浏览器完成 Meoo 授权；远程访问面板时可粘贴登录后地址栏里的完整回调地址"
        })),
        _ => {
            let _ = clear(&snap);
            Ok(json!({ "state": "failed", "message": "Meoo 登录已取消或过期，请重新发起" }))
        }
    }
}

pub fn cancel(params: &Value) -> Result<Value> {
    flow(params)?;
    let _ = sdk::cookie_login::cancel(params);
    if let Ok(snap) = snapshot() {
        if !snap.value.is_null() {
            let _ = clear(&snap);
        }
    }
    Ok(Value::Null)
}