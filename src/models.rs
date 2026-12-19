//! Meoo Agent 模型目录：来自 `/open/v1/projects/{project}/agent/capabilities`。
//!
//! 上游只给 canonical 模型 id/name 和三种性能档位（fast / standard / deep）。
//! 目录把它展开成 `模型id@档位` 的可选行：请求时拆回 `model` + `speed_tier` 发给 Agent Run。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::{account, client, endpoints, project};

pub fn empty() -> Value {
    json!({ "models": [], "meta": { "remote": false, "refreshed_at": 0 } })
}

pub fn list(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(empty());
    }
    let value = sdk::catalog::cached()?;
    Ok(if value["models"].is_array() && value["meta"].is_object() {
        value
    } else {
        empty()
    })
}

pub fn refresh(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        // 主程序会为每个账号单独调度；尚未加号不是上游失败。
        return Ok(sdk::catalog::unchanged(0));
    }
    let record = account::prepare()?;
    let secret = &record["secret"];
    let api_key = account::bearer(secret)?;
    let project_id = project::project_of(&api_key, secret)?;
    let path = endpoints::capabilities_path(&project_id);
    let data = match client::get_data(
        &api_key,
        &project_id,
        "GET",
        &path,
        None,
        "读取 Agent 模型目录",
        30_000,
    ) {
        Ok(data) => data,
        Err(error) if matches!(error.status, Some(401)) || error.code.as_deref() == Some("account_changed") => {
            return Err(error)
        }
        Err(error) => return Ok(sdk::catalog::failed(&error.message)),
    };
    account::ensure_current(&record)?;
    match parse_catalog(&data) {
        Ok(models) if !models.is_empty() => Ok(sdk::catalog::refreshed(models)),
        Ok(_) => Ok(sdk::catalog::failed(
            "Meoo Agent 能力接口没有返回可选模型（项目可能尚未开通 Agent 能力）",
        )),
        Err(message) => Ok(sdk::catalog::failed(&message)),
    }
}

fn clean_id(raw: &str) -> String {
    let id = raw.trim();
    if id.is_empty() || id.len() > 200 || id.chars().any(char::is_control) {
        return String::new();
    }
    id.to_string()
}

fn tier_label(id: &str) -> String {
    match id {
        "fast" => "快速".to_string(),
        "standard" => "标准".to_string(),
        "deep" => "深度".to_string(),
        other => other.to_string(),
    }
}

/// 解析 capabilities 响应为目录条目。
pub fn parse_catalog(data: &Value) -> std::result::Result<Vec<Value>, String> {
    let root = if data["models"].is_array() {
        data
    } else if data["data"]["models"].is_array() {
        &data["data"]
    } else {
        return Err("Meoo Agent 能力响应缺少 models 数组".to_string());
    };
    let models = root["models"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut tiers: Vec<(String, String)> = Vec::new();
    for row in root["speed_tiers"].as_array().into_iter().flatten() {
        let id = clean_id(row["id"].as_str().unwrap_or(""));
        if id.is_empty() || id.len() > 32 {
            continue;
        }
        let name = account::clean(row["name"].as_str().unwrap_or(""), 40);
        let name = if name.is_empty() { tier_label(&id) } else { name };
        if !tiers.iter().any(|(existing, _)| existing == &id) {
            tiers.push((id, name));
        }
        if tiers.len() >= 8 {
            break;
        }
    }
    if tiers.is_empty() {
        tiers = vec![
            ("fast".to_string(), "快速".to_string()),
            ("standard".to_string(), "标准".to_string()),
            ("deep".to_string(), "深度".to_string()),
        ];
    }

    let default_model = root["defaults"]["model"].as_str().unwrap_or("").trim().to_string();
    let default_tier = root["defaults"]["speed_tier"]
        .as_str()
        .unwrap_or("standard")
        .trim()
        .to_string();

    let mut catalog = Vec::new();
    for row in models {
        let model_id = clean_id(row["id"].as_str().unwrap_or(""));
        if model_id.is_empty() || model_id.eq_ignore_ascii_case("auto") {
            continue;
        }
        let raw_name = account::clean(row["name"].as_str().unwrap_or(""), 100);
        let model_name = if raw_name.is_empty() { model_id.clone() } else { raw_name };
        for (tier_id, tier_name) in &tiers {
            let mut entry = json!({
                "id": format!("{model_id}@{tier_id}"),
                "name": format!("{model_name} · {tier_name}"),
                "kind": "chat",
                "supportsToolCall": false,
                "supportsReasoning": false,
                "supportsImages": false,
                "upstreamKey": model_id,
                "speedTier": tier_id,
            });
            if model_id == default_model && tier_id == &default_tier {
                entry["isDefault"] = json!(true);
            }
            catalog.push(entry);
            if catalog.len() >= 1024 {
                return Ok(catalog);
            }
        }
    }
    Ok(catalog)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_models_by_speed_tier() {
        let data = json!({
            "object": "agent_capabilities",
            "models": [
                { "id": "qwen3.7-plus", "name": "Qwen 3.7 Plus" },
                { "id": "auto", "name": "Auto" }
            ],
            "speed_tiers": [
                { "id": "fast", "name": "快速" },
                { "id": "standard", "name": "标准" },
                { "id": "deep", "name": "深度" }
            ],
            "defaults": { "model": "qwen3.7-plus", "speed_tier": "standard" }
        });
        let catalog = parse_catalog(&data).unwrap();
        assert_eq!(catalog.len(), 3);
        assert_eq!(catalog[0]["id"], "qwen3.7-plus@fast");
        assert_eq!(catalog[1]["name"], "Qwen 3.7 Plus · 标准");
        assert_eq!(catalog[1]["isDefault"], true);
        assert_eq!(catalog[2]["speedTier"], "deep");
        assert!(catalog.iter().all(|row| row["id"] != "auto@fast"));
    }

    #[test]
    fn falls_back_to_default_tiers() {
        let data = json!({ "models": [{ "id": "m1", "name": "M1" }] });
        let catalog = parse_catalog(&data).unwrap();
        assert_eq!(catalog.len(), 3);
        assert_eq!(catalog[2]["id"], "m1@deep");
    }

    #[test]
    fn rejects_missing_models() {
        assert!(parse_catalog(&json!({ "object": "x" })).is_err());
    }
}