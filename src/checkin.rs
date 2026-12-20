//! 每日登录积分（签到）。
//!
//! 原 Web 客户端的签到链路是 `GET /api/mc/entitlement/init`，只认网页 Cookie
//! （`oneday_sid` + `login_oneday_ticket`）+ 浏览器指纹头；Bearer API Key 打这个
//! 接口会返回 401 NEED_LOGIN，所以本插件在账号里额外保存网页 Cookie 供签到使用。
//!
//! 结果判定：
//! - `dailyLoginGranted=true` 且金额 > 0 → claimed（credit 取实际发放值）
//! - `dailyLoginSkipReason=ALREADY_GRANTED_TODAY` → done
//! - Cookie 失效（401/403/NEED_LOGIN）→ failed，提示更新 Cookie
//! - 没有 Cookie：只读核对控制面（entitlement / points 今日 DAILY_LOGIN 发放），
//!   已到账记 done，否则 ineligible 并提示补充 Cookie，绝不伪报。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};
use agent2api_wasm_sdk::AccountLock;

use crate::{account, client, endpoints};

/// 把毫秒时间戳换算成北京时间日期（YYYY-MM-DD）。
pub fn beijing_date_from_ms(ms: i64) -> String {
    let days = (ms.saturating_add(8 * 3_600_000)).div_euclid(86_400_000);
    civil_from_days(days)
}

/// Howard Hinnant 的 civil_from_days 算法（无时区依赖）。
fn civil_from_days(days: i64) -> String {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).clamp(0, 146_096);
    let yoe = ((doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365).clamp(0, 399);
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// 上游发放记录里的日期（`YYYY-MM-DD...` 或毫秒时间戳）→ 北京日。
pub fn day_of(raw: &str) -> String {
    let text = raw.trim();
    if text.len() >= 10 {
        let bytes = text.as_bytes();
        if bytes[4] == b'-'
            && bytes[7] == b'-'
            && text[..4].bytes().all(|b| b.is_ascii_digit())
            && text[5..7].bytes().all(|b| b.is_ascii_digit())
            && text[8..10].bytes().all(|b| b.is_ascii_digit())
        {
            return text[..10].to_string();
        }
    }
    if let Ok(number) = text.parse::<i64>() {
        if number > 1_000_000_000 {
            let ms = if number < 100_000_000_000 {
                number * 1_000
            } else {
                number
            };
            return beijing_date_from_ms(ms);
        }
    }
    String::new()
}

fn report(outcome: &str, message: &str, credit: Option<&str>) -> Value {
    json!({ "outcome": outcome, "message": message, "credit": credit, "streak": null, "retryAt": null })
}

fn format_amount(value: f64) -> String {
    if (value.fract()).abs() < 0.005 {
        format!("{}", value.round() as i64)
    } else {
        format!("{value:.2}")
    }
}

/// 积分账本里是否有今天（北京日）的 DAILY_LOGIN 发放记录（与原网页端判定一致）。
pub fn has_daily_login_grant_today(active_grants: &Value, today: &str) -> bool {
    if today.is_empty() {
        return false;
    }
    for grant in active_grants.as_array().into_iter().flatten() {
        let source_type = account::text(grant, &["sourceType", "source"]).to_ascii_uppercase();
        let source_name = grant["sourceTypeName"].as_str().unwrap_or("");
        if source_type != "DAILY_LOGIN" && !source_name.contains("每日登录") {
            continue;
        }
        let details = grant["grantDetails"]
            .as_array()
            .filter(|rows| !rows.is_empty());
        let rows: Vec<&Value> = match details {
            Some(rows) => rows.iter().collect(),
            None => vec![grant],
        };
        for detail in rows {
            let raw = account::text(detail, &["effectiveDate", "grantDate", "createdAt"]);
            if !raw.is_empty() && day_of(&raw) == today {
                return true;
            }
        }
    }
    false
}

/// 无 Cookie 时的只读证据：控制面 entitlement + points（只看今日是否已到账）。
fn control_evidence_today(secret: &Value) -> Option<bool> {
    let api_key = account::bearer(secret).ok()?;
    let project_id = account::scalar(secret, &["projectUrlId", "project_url_id"]);
    if let Ok(ent) = client::get_data(
        &api_key,
        &project_id,
        "GET",
        endpoints::ENTITLEMENT_PATH,
        None,
        "核对每日登录权益",
        20_000,
    ) {
        if ent["dailyLoginGranted"] == true || ent["data"]["dailyLoginGranted"] == true {
            return Some(true);
        }
    }
    let points = client::get_data(
        &api_key,
        &project_id,
        "GET",
        endpoints::POINTS_PATH,
        None,
        "核对积分发放记录",
        20_000,
    )
    .ok()?;
    let now = sdk::now();
    if now <= 0 {
        return Some(false);
    }
    let today = beijing_date_from_ms(now);
    let grants = points["activeGrants"]
        .as_array()
        .or_else(|| points["data"]["activeGrants"].as_array());
    match grants {
        Some(rows) => Some(has_daily_login_grant_today(&Value::Array(rows.clone()), &today)),
        None => Some(false),
    }
}

pub fn claim() -> Result<Value> {
    // 先按需续期（内部短暂持有账号锁），再进入签到锁，避免锁内重入。
    let _ = account::prepare()?;
    let _lock = AccountLock::acquire()?;
    let record = account::current()?;
    let secret = &record["secret"];
    let cookie = account::web_cookie(secret);
    if cookie.is_empty() {
        if control_evidence_today(secret) == Some(true) {
            return Ok(report("done", "今日每日登录积分已到账", None));
        }
        return Ok(report(
            "ineligible",
            "当前账号还没有 meoo.com 网页 Cookie，无法自动领取每日登录积分：请对账号点「重新登录 / 网页登录」走一次「Meoo 网页登录」（内嵌官方登录窗口会自动保存 Cookie 并创建 API Key，之后每天可自动签到）；也可改用「Meoo API Key」方式并填写网页 Cookie（含 oneday_sid 与 login_oneday_ticket），或到 meoo.com 手动登录领取",
            None,
        ));
    }

    let reply = client::web_get(endpoints::WEB_ENTITLEMENT_INIT_PATH, &cookie, 20_000)?;
    if client::web_need_login(reply.status, &reply.body) {
        return Ok(report(
            "failed",
            "网页 Cookie 已失效（NEED_LOGIN），请刷新 meoo.com 重新登录后把新的整行 Cookie 更新到账号里再签到",
            None,
        ));
    }
    if !reply.is_success() {
        let detail = client::error_text(&reply.body, &reply.raw);
        let message = if detail.is_empty() {
            format!("签到失败：HTTP {}", reply.status)
        } else {
            format!("签到失败：{detail}")
        };
        return Ok(report("failed", &message, None));
    }
    account::ensure_current(&record)?;

    let data = reply.body.get("data").unwrap_or(&reply.body);
    if data["dailyLoginGranted"] == true {
        let amount = account::number(&data["dailyLoginGrantAmount"]).unwrap_or(0.0);
        if amount > 0.0 {
            let credit = format_amount(amount);
            return Ok(report(
                "claimed",
                &format!("每日登录已到账 {credit} 积分"),
                Some(&credit),
            ));
        }
        return Ok(report(
            "failed",
            "签到接口回报已发放，但没有可识别的积分金额，请在 meoo.com 确认到账",
            None,
        ));
    }
    let skip_reason = data["dailyLoginSkipReason"].as_str().unwrap_or("").trim();
    if skip_reason == "ALREADY_GRANTED_TODAY" {
        return Ok(report("done", "今日每日登录积分已到账", None));
    }
    let upper = skip_reason.to_ascii_uppercase();
    if upper.contains("INELIGIBLE") || upper.contains("NOT_ELIGIBLE") || upper.contains("DISABLED") {
        let suffix = if skip_reason.is_empty() {
            String::new()
        } else {
            format!("（{skip_reason}）")
        };
        return Ok(report(
            "ineligible",
            &format!("当前账号没有可领取的每日登录积分{suffix}"),
            None,
        ));
    }
    let suffix = if skip_reason.is_empty() {
        String::new()
    } else {
        format!("（{skip_reason}）")
    };
    Ok(report(
        "failed",
        &format!("今日无新发放，未确认到账{suffix}：请打开 meoo.com 确认"),
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_timestamps_to_beijing_date() {
        assert_eq!(beijing_date_from_ms(0), "1970-01-01");
        // 2026-12-18 16:30:00 UTC = 2026-12-19 00:30 北京时间
        assert_eq!(beijing_date_from_ms(1_797_611_400_000), "2026-12-19");
        assert_eq!(day_of("2026-12-19 08:00:00"), "2026-12-19");
        assert_eq!(day_of("2026-12-19"), "2026-12-19");
        assert_eq!(day_of(""), "");
    }

    #[test]
    fn finds_today_daily_login_grant() {
        let grants = json!([
            { "sourceType": "INVITE", "grantDetails": [{ "effectiveDate": "2026-12-19" }] },
            { "sourceType": "DAILY_LOGIN", "grantDetails": [{ "effectiveDate": "2026-12-18" }] }
        ]);
        assert!(!has_daily_login_grant_today(&grants, "2026-12-19"));
        let grants = json!([
            { "sourceTypeName": "每日登录奖励", "grantDetails": [{ "effectiveDate": "2026-12-19 09:00:00" }] }
        ]);
        assert!(has_daily_login_grant_today(&grants, "2026-12-19"));
    }
}