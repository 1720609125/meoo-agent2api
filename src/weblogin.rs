//! Meoo 网页登录：宿主内嵌官方登录窗口，自动捕获 meoo.com 网页 Cookie。
//!
//! 为什么需要它：每日登录积分（签到）只认网页会话 Cookie（`oneday_sid` +
//! `login_oneday_ticket`），设备授权只发放 `meoo_ak_` API Key，拿不到网页 Cookie。
//! 因此主登录方式改为「宿主内嵌浏览器完成官方登录 → 宿主把 Cookie 交给
//! `login.callback`」：
//!
//! 1. `sdk::cookie_login::start("meoo", "https://meoo.com", …)` 让宿主在官方登录窗口
//!    打开 meoo.com（未登录会自动跳阿里云 SSO：`account.aliyun.com`）；
//! 2. 用户在内嵌窗口完成登录，宿主捕获 meoo.com 的 Cookie 并回调 `login.callback`；
//! 3. `account::normalize` 识别出「只有 Cookie、没有 API Key」，用 Cookie 调
//!    `/cli/auth/approve` 自动批准一个 CLI 授权会话换取 `meoo_ak_` API Key；
//! 4. 账号同时保存 API Key（对话 / 模型 / 积分用量）与网页 Cookie（每日签到）。
//!
//! 网页 / 手机面板拿不到内嵌窗口时，保留「API Key + 网页 Cookie」与「凭据文本导入」
//! 两种表单方式，以及「网页设备授权登录（仅 API Key）」备用入口。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{account, endpoints, login, oauth};

/// 内嵌登录窗口允许访问的域名：Meoo 主站 + 阿里云 SSO 登录域名。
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

const INSTRUCTIONS: &str = "请在官方登录窗口完成 Meoo 登录（阿里云账号密码 / 短信验证码 / 扫码）；成功后自动创建个人 API Key 并保存 meoo.com 网页 Cookie，可直接对话与每日签到。网页 / 手机面板请改用「Meoo API Key」并填写网页 Cookie，或导入凭据文本。";

pub fn start(params: &Value) -> Result<Value> {
    let payload = &params["payload"];
    if let Some(index) = payload.get("methodIndex").and_then(Value::as_u64) {
        if index != 0 {
            return Err(Error::http(400, "Meoo 网页登录方式无效，请重新选择"));
        }
    }
    if payload["mode"] == "external" {
        return Err(Error::http(
            400,
            "Meoo 网页登录需要宿主桌面内嵌登录窗口（用于自动捕获签到 Cookie）；系统浏览器或手机请改用「Meoo API Key」并填写网页 Cookie",
        ));
    }
    let (name, project_input) = login::login_fields(payload)?;
    let snap = login::prepare_idle()?;
    let mut started = sdk::cookie_login::start(endpoints::PROVIDER_ID, endpoints::BASE, ALLOWED_HOSTS)?;
    let flow = started["flow"]
        .as_str()
        .filter(|flow| flow.starts_with("cookie_login_") && flow.len() <= 128)
        .ok_or_else(|| Error::http(503, "宿主未创建有效的 Meoo 网页登录流程"))?
        .to_string();
    let created = oauth::now()?;
    login::put(
        &snap,
        json!({
            "phase": "web",
            "flow": flow,
            "created_at": created,
            "name": name,
            "project_url_id": project_input
        }),
        TTL_MS,
    )?;
    started["instructions"] = json!(INSTRUCTIONS);
    Ok(started)
}

/// 宿主捕获 Cookie 后调用 `login.callback`：把开始登录时填写的备注名 / 项目 urlId
/// 带进 `account::normalize`，再由它校验 Cookie → 换 API Key → 解析项目 → 保存账号。
pub fn callback(params: &Value) -> Result<Value> {
    let flow = login::flow(params)?;
    let snap = login::snapshot()?;
    if !snap.compatible
        || snap.value.is_null()
        || snap.value["phase"].as_str() != Some("web")
        || snap.value["flow"].as_str() != Some(flow.as_str())
    {
        return Ok(json!({
            "state": "failed",
            "message": "Meoo 网页登录状态已变化或已过期，请重新发起「Meoo 网页登录」"
        }));
    }
    let name = snap.value["name"].as_str().unwrap_or("").to_string();
    let project = snap.value["project_url_id"].as_str().unwrap_or("").to_string();
    let result = sdk::cookie_login::callback(endpoints::PROVIDER_ID, params, |input| {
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
    });
    let _ = login::clear(&snap);
    result
}

pub fn poll(flow: &str) -> Result<Value> {
    let pending = sdk::session_get(flow)?;
    if pending["provider"] == endpoints::PROVIDER_ID && pending["state"] == "waiting" {
        return Ok(json!({
            "state": "pending",
            "hint": "请在官方登录窗口完成 Meoo 登录（阿里云账号密码 / 短信验证码 / 扫码）…"
        }));
    }
    Ok(json!({
        "state": "failed",
        "message": "Meoo 网页登录已取消或过期，请重新发起"
    }))
}