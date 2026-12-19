//! Meoo 项目（urlId）解析：显式填写 > 身份默认项目 > 唯一项目 > 自动创建。
//!
//! Agent OpenAPI 的路径参数 `project_id` 就是项目 urlId（如 `event-signup-demo`）。
//! 多项目且未指定时必须报错列出来，不能悄悄挑一个。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, client, endpoints};

#[derive(Clone, Debug)]
pub struct Project {
    pub url_id: String,
    pub name: String,
}

/// 读取账号下的项目列表（最多 50 个）。
pub fn list(api_key: &str) -> Result<Vec<Project>> {
    let path = format!("{}?page_size=50", endpoints::PROJECTS_PATH);
    let data = client::get_data(api_key, "", "GET", &path, None, "读取项目列表", 30_000)?;
    let rows: &[Value] = if let Some(rows) = data.as_array() {
        rows
    } else if let Some(rows) = data["list"].as_array() {
        rows
    } else if let Some(rows) = data["items"].as_array() {
        rows
    } else if let Some(rows) = data["projects"].as_array() {
        rows
    } else {
        return Err(Error::http(502, "Meoo 项目列表响应格式无法识别"));
    };
    let mut projects = Vec::new();
    for row in rows {
        if !row.is_object() {
            continue;
        }
        let url_id = account::scalar(
            row,
            &["url_id", "urlId", "urlID", "project_url_id", "projectUrlId"],
        );
        if url_id.is_empty() || url_id.len() > 200 || url_id.chars().any(char::is_control) {
            continue;
        }
        let name = account::clean(&account::text(row, &["name", "title"]), 80);
        projects.push(Project { url_id, name });
        if projects.len() >= 200 {
            break;
        }
    }
    Ok(projects)
}

fn pick_existing(projects: Vec<Project>) -> Result<Option<String>> {
    if projects.len() == 1 {
        return Ok(Some(projects[0].url_id.clone()));
    }
    if projects.len() > 1 {
        let names = projects
            .iter()
            .take(5)
            .map(|item| {
                if item.name.is_empty() {
                    item.url_id.clone()
                } else {
                    format!("{}（{}）", item.name, item.url_id)
                }
            })
            .collect::<Vec<_>>()
            .join("、");
        return Err(Error::http(
            400,
            format!(
                "该 API Key 下有多个 Meoo 项目：{names}；请在登录表单的「项目 urlId」里填写要使用的项目（例如 {}）",
                projects[0].url_id
            ),
        ));
    }
    Ok(None)
}

/// 没有可用项目时自动创建（与原 CLI 一致：先带项目名，不行再空对象）。
fn create(api_key: &str) -> Result<String> {
    let mut last_error = String::new();
    let candidates = [json!({ "name": "AI 服务" }), json!({})];
    for body in candidates {
        match client::get_data(
            api_key,
            "",
            "POST",
            endpoints::PROJECTS_PATH,
            Some(&body),
            "自动创建项目",
            30_000,
        ) {
            Ok(data) => {
                let nested = data.get("project").cloned().unwrap_or(Value::Null);
                let mut url_id = account::scalar(
                    &data,
                    &["url_id", "urlId", "urlID", "project_url_id", "projectUrlId"],
                );
                if url_id.is_empty() {
                    url_id = account::scalar(
                        &nested,
                        &["url_id", "urlId", "urlID", "project_url_id", "projectUrlId"],
                    );
                }
                if !url_id.is_empty()
                    && url_id.len() <= 200
                    && !url_id.chars().any(char::is_control)
                {
                    return Ok(url_id);
                }
                // 创建成功但没回 urlId：重新列表确认。
                if let Ok(projects) = list(api_key) {
                    if let Some(found) = pick_existing(projects)? {
                        return Ok(found);
                    }
                }
                last_error = "创建响应没有返回项目 urlId".to_string();
            }
            Err(error) => {
                // 网络/凭据错误不再换 body 重试。
                if matches!(error.status, Some(401 | 403 | 409) | None) {
                    return Err(error);
                }
                last_error = error.message;
            }
        }
    }
    Err(Error::http(
        502,
        format!(
            "当前 API Key 下还没有 Meoo 项目，自动创建项目失败：{last_error}。请先在 meoo.com 创建一个项目后重试"
        ),
    ))
}

fn pick_or_create(api_key: &str) -> Result<String> {
    let projects = list(api_key)?;
    if let Some(found) = pick_existing(projects)? {
        return Ok(found);
    }
    create(api_key)
}

/// 登录时按 显式 > 身份默认 > 唯一项目 > 自动创建 解析项目。
pub fn resolve(api_key: &str, explicit: &str, identity_project: &str) -> Result<String> {
    if !explicit.is_empty() {
        return Ok(explicit.to_string());
    }
    if !identity_project.is_empty() {
        return Ok(identity_project.to_string());
    }
    pick_or_create(api_key)
}

/// 对话 / 目录 / 用量时取项目：优先已保存的，缺失时（旧账号）回退到身份/项目列表。
pub fn project_of(api_key: &str, secret: &Value) -> Result<String> {
    let stored = account::scalar(secret, &["projectUrlId", "project_url_id"]);
    if !stored.is_empty() {
        return Ok(stored);
    }
    let ident = client::get_data(
        api_key,
        "",
        "GET",
        endpoints::IDENTITY_PATH,
        None,
        "读取账号身份",
        20_000,
    )?;
    let identity_project = account::scalar(&ident, &["project_url_id", "projectUrlId"]);
    if !identity_project.is_empty() {
        return Ok(identity_project);
    }
    pick_or_create(api_key)
}