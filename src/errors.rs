//! 上游错误分类（宿主在首帧前 / 错误体返回时用）。

use agent2api_wasm_sdk::{json, Value};

pub fn status_of(params: &Value) -> u16 {
    ["status", "status_code", "code"]
        .iter()
        .find_map(|key| {
            let value = &params[*key];
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse::<u64>().ok()))
        })
        .filter(|status| (100..600).contains(status))
        .map(|status| status as u16)
        .unwrap_or(502)
}

fn quota_like(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "quota",
        "insufficient",
        "balance",
        "credit",
        "rate limit",
        "too many requests",
        "额度",
        "积分不足",
        "余额不足",
        "限流",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub fn classify(status: u16, body: &Value) -> Value {
    let detail = crate::client::error_text(body, "");
    let status = if (400..600).contains(&status) { status } else { 502 };
    let (kind, message) = if status == 429 {
        (
            "quota_limited",
            if detail.is_empty() {
                "Meoo 请求被限流（HTTP 429），请稍后重试".to_string()
            } else {
                format!("Meoo 请求被限流（HTTP 429）：{detail}")
            },
        )
    } else if status == 401 {
        (
            "token_expired",
            "Meoo API Key 无效或已过期：请到 meoo.com → 设置 → API 密钥 重新生成后更新账号"
                .to_string(),
        )
    } else if status == 403 && quota_like(&detail) {
        (
            "quota_limited",
            if detail.is_empty() {
                "Meoo 额度或权限不足（HTTP 403）".to_string()
            } else {
                format!("Meoo 额度或权限不足（HTTP 403）：{detail}")
            },
        )
    } else if status == 403 {
        (
            "fatal",
            if detail.is_empty() {
                "Meoo 拒绝访问（HTTP 403）：请确认 API Key 的 Scope 与项目权限".to_string()
            } else {
                format!("Meoo 拒绝访问（HTTP 403）：{detail}")
            },
        )
    } else {
        (
            "fatal",
            if detail.is_empty() {
                format!("Meoo 上游请求失败（HTTP {status}）")
            } else {
                format!("Meoo 上游请求失败（HTTP {status}）：{detail}")
            },
        )
    };
    json!({
        "kind": kind,
        "status": status,
        "message": message,
        "upstream_code": null,
        "reset_at": null
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_statuses() {
        assert_eq!(classify(429, &Value::Null)["kind"], "quota_limited");
        assert_eq!(classify(401, &Value::Null)["kind"], "token_expired");
        assert_eq!(
            classify(403, &json!({ "message": "insufficient quota" }))["kind"],
            "quota_limited"
        );
        assert_eq!(classify(403, &json!({ "message": "forbidden" }))["kind"], "fatal");
        assert_eq!(classify(400, &Value::Null)["kind"], "fatal");
    }

    #[test]
    fn reads_status_from_params() {
        assert_eq!(status_of(&json!({ "status": 429 })), 429);
        assert_eq!(status_of(&json!({ "status": "401" })), 401);
        assert_eq!(status_of(&json!({})), 502);
    }
}