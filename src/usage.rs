//! 积分用量：控制面 `GET /open/v1/cli-compat/account/points`（只读、不消耗积分）。
//!
//! 读数：可用余额 / 累计消耗 / 冻结余额 + 有效赠送批次（剩余量与到期日）。
//! 任一读数缺失时保留 null，不把未知写成 0。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, client, endpoints};

pub const PROVIDER_ID: &str = endpoints::PROVIDER_ID;

fn display(value: f64) -> String {
    if (value.fract()).abs() < 0.005 {
        format!("{}", value.round() as i64)
    } else {
        format!("{value:.2}")
    }
}

pub struct ParsedPoints {
    pub available: Option<f64>,
    pub consumed: Option<f64>,
    pub frozen: Option<f64>,
    pub grants: Vec<Value>,
    pub next_expiry: Option<String>,
}

/// 解析 points 响应（兼容已拆包与再包一层 data 的形态）。
pub fn parse_points(data: &Value) -> ParsedPoints {
    let root = if data["account"].is_object() {
        data
    } else if data["data"]["account"].is_object() {
        &data["data"]
    } else {
        data
    };
    let account = &root["account"];
    let available = account::number(&account["availableBalance"]).filter(|value| *value >= 0.0);
    let consumed = account::number(&account["totalConsumed"]).filter(|value| *value >= 0.0);
    let frozen = account::number(&account["frozenBalance"]).filter(|value| *value >= 0.0);

    let mut grants = Vec::new();
    for grant in root["activeGrants"].as_array().into_iter().flatten() {
        if !grant.is_object() {
            continue;
        }
        let source_type = account::text(grant, &["sourceType", "source"]);
        let source_name = account::clean(&account::text(grant, &["sourceTypeName"]), 40);
        let details = grant["grantDetails"]
            .as_array()
            .filter(|rows| !rows.is_empty());
        let rows: Vec<&Value> = match details {
            Some(rows) => rows.iter().collect(),
            None => vec![grant],
        };
        for detail in rows {
            if !detail.is_object() {
                continue;
            }
            let Some(remaining) =
                account::number(&detail["remainingAmount"]).filter(|value| *value > 0.0)
            else {
                continue;
            };
            let expires = account::text(detail, &["expiresDate", "expireDate"]);
            let expires_date: Option<String> = expires
                .get(..10)
                .filter(|prefix| prefix.len() == 10)
                .map(str::to_string);
            grants.push(json!({
                "sourceType": source_type,
                "sourceName": source_name,
                "remaining": remaining,
                "expiresDate": expires_date,
            }));
            if grants.len() >= 50 {
                break;
            }
        }
        if grants.len() >= 50 {
            break;
        }
    }
    let next_expiry = grants
        .iter()
        .filter_map(|row| row["expiresDate"].as_str().map(str::to_string))
        .min();

    ParsedPoints {
        available,
        consumed,
        frozen,
        grants,
        next_expiry,
    }
}

pub fn query() -> Result<Value> {
    let record = account::prepare()?;
    let secret = &record["secret"];
    let api_key = account::bearer(secret)?;
    let project_id = account::scalar(secret, &["projectUrlId", "project_url_id"]);
    let data = client::get_data(
        &api_key,
        &project_id,
        "GET",
        endpoints::POINTS_PATH,
        None,
        "读取积分账户",
        30_000,
    )?;
    account::ensure_current(&record)?;

    let parsed = parse_points(&data);
    if parsed.available.is_none() && parsed.consumed.is_none() && parsed.frozen.is_none() {
        return Err(Error::http(
            502,
            "Meoo 积分接口未返回可识别的余额读数，不能把未知余额显示为零",
        ));
    }

    let mut credits = Vec::new();
    if let Some(value) = parsed.available {
        credits.push(json!({
            "key": "available", "name": "可用积分", "balance": value, "display": display(value),
            "unit": "积分", "snapshot": true
        }));
    }
    if let Some(value) = parsed.consumed {
        credits.push(json!({
            "key": "consumed", "name": "累计消耗", "used": value, "display": display(value),
            "unit": "积分", "snapshot": true
        }));
    }
    if let Some(value) = parsed.frozen {
        credits.push(json!({
            "key": "frozen", "name": "冻结积分", "balance": value, "display": display(value),
            "unit": "积分", "snapshot": true
        }));
    }

    let mut wallets = Vec::new();
    if let Some(value) = parsed.available {
        let mut wallet = json!({
            "type": "credits", "displayName": "可用积分", "balance": value,
            "unit": "积分", "snapshot": true
        });
        if let Some(consumed) = parsed.consumed {
            wallet["used"] = json!(consumed);
        }
        if let Some(frozen) = parsed.frozen.filter(|value| *value > 0.0) {
            wallet["frozen"] = json!(frozen);
        }
        if let Some(next) = &parsed.next_expiry {
            wallet["expiresAt"] = json!(next);
        }
        wallets.push(wallet);
    }

    let quota_sources = parsed
        .available
        .map(|available| {
            json!([{
                "id": "account", "provider": PROVIDER_ID, "label": "积分账户", "unit": "积分",
                "remaining": available, "total": null, "used": parsed.consumed, "unlimited": false
            }])
        })
        .unwrap_or_else(|| json!([]));

    let mut report = json!({
        "provider": PROVIDER_ID,
        "plan": "Meoo 秒悟",
        "unit": "积分",
        "available": parsed.available,
        "availableView": parsed.available.map(|value| format!("{} 积分", display(value))),
        "balance": parsed.available,
        "used": parsed.consumed,
        "credits": credits,
        "wallets": wallets,
        "quotaSources": quota_sources,
        "grants": parsed.grants,
        "raw": {
            "account": data["account"].clone(),
            "activeGrants": data["activeGrants"].clone(),
        },
    });
    if let Some(next) = parsed.next_expiry {
        report["nextExpiry"] = json!(next);
    }
    Ok(report)
}

/// `admin.action quota.sources`：从用量报告里抽回额度源列表。
pub fn sources(payload: &Value) -> Value {
    let report = payload.get("report").unwrap_or(payload);
    json!(report["quotaSources"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_points_and_grants() {
        let data = json!({
            "account": {
                "availableBalance": 1320,
                "totalConsumed": "480",
                "frozenBalance": 0
            },
            "activeGrants": [{
                "sourceType": "DAILY_LOGIN",
                "sourceTypeName": "每日登录",
                "grantDetails": [
                    { "remainingAmount": 100, "expiresDate": "2026-12-20 23:59:59" },
                    { "remainingAmount": 0, "expiresDate": "2026-12-01" }
                ]
            }]
        });
        let parsed = parse_points(&data);
        assert_eq!(parsed.available, Some(1320.0));
        assert_eq!(parsed.consumed, Some(480.0));
        assert_eq!(parsed.frozen, Some(0.0));
        assert_eq!(parsed.grants.len(), 1);
        assert_eq!(parsed.grants[0]["remaining"], 100.0);
        assert_eq!(parsed.grants[0]["expiresDate"], "2026-12-20");
        assert_eq!(parsed.next_expiry.as_deref(), Some("2026-12-20"));
    }

    #[test]
    fn keeps_unknown_readings_null() {
        let parsed = parse_points(&json!({ "account": { "availableBalance": null } }));
        assert_eq!(parsed.available, None);
        assert!(parsed.consumed.is_none());
        assert!(parsed.frozen.is_none());
    }

    #[test]
    fn display_formats_numbers() {
        assert_eq!(display(12.0), "12");
        assert_eq!(display(12.5), "12.50");
    }
}