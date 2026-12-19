//! Meoo（秒悟）Agent 对话：官方 Agent Run OpenAPI + 原客户端同款会话续接。
//!
//! ── 复话（按原客户端机制）────────────────────────────────────
//! 原 Web 客户端每轮只发「这一轮的新问题」，再用会话标识（Web 端是 taskId，
//! OpenAPI 是 `conversation_id`）续接历史上下文，而不是把整段聊天记录再拼一遍。
//! 这里同样处理：
//! - 宿主会话态（`state::conversation_*`）里保存 `conversation_id` + 账号 + 项目；
//! - 同一宿主会话的后续轮次只发送最新一条用户消息，并带上 `conversation_id`；
//! - 首轮（或旧会话 404 失效）把完整 messages 折叠成一条消息，启动新会话并保存
//!   响应里的 `conversation_id`；
//! - 请求头指纹与官方 CLI（@aliyun-meoo/cli）一致：`X-Meoo-Client: cli`、
//!   `X-Meoo-CLI-Version`、`X-Meoo-Request-Id: cli_req_<uuid>`、`OneDay-App-Id`，
//!   启动请求带 `Idempotency-Key`。
//!
//! ── 事件流 ──────────────────────────────────────────────────
//! `GET .../runs/{run_id}/events` 是具名 SSE（`event: message.delta` 等）。自写帧解析：
//! - `message.delta` 追加；`message.snapshot` 整段替换（已输出的部分不重复发）；
//! - `run.usage` 按 `usage_id` 去重累加 `credits_used`；
//! - `run.input_required`：confirmation 自动 approve；answers 用 schema 默认值或
//!   「请按你的最佳判断继续」自动回复（400 时把 Agent 的问题带给用户）；
//! - `run.superseded` 有 `current_run_id` 就切到新 Run 继续订阅；
//! - 429 遵循 `Retry-After`（上限 70s）加抖动；终态前断线不带 Last-Event-ID 重连同一 Run。

use std::collections::HashSet;

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::{account, client, endpoints, project};

const STATE_NAMESPACE: &str = "meoo-runtime";
const STATE_KEY: &str = "conversation";
const STATE_SCHEMA: u32 = 1;
const MAX_CONNECTIONS: u32 = 12;
const MAX_EVENTS: usize = 200_000;
const MAX_SSE_BUFFER: usize = 8 * 1024 * 1024;
const MAX_MESSAGE_CHARS: usize = 100_000;

// ── SSE 帧解析 ────────────────────────────────────────────────

#[derive(Default)]
struct SseBuffer {
    buf: Vec<u8>,
    scanned: usize,
}

impl SseBuffer {
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<(String, Value)>> {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_SSE_BUFFER {
            return Err(Error::http(502, "Meoo Agent 事件帧超过 8 MiB 上限"));
        }
        let mut frames = Vec::new();
        loop {
            let Some((index, separator)) = find_boundary(&self.buf, &mut self.scanned) else {
                break;
            };
            let end = index + separator;
            let frame: Vec<u8> = self.buf.drain(..end).collect();
            self.scanned = 0;
            if let Some(event) = parse_frame(&frame[..index]) {
                frames.push(event);
            }
        }
        Ok(frames)
    }
}

fn find_boundary(buf: &[u8], scanned: &mut usize) -> Option<(usize, usize)> {
    let mut i = scanned.saturating_sub(3);
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    *scanned = buf.len();
    None
}

fn parse_frame(frame: &[u8]) -> Option<(String, Value)> {
    let text = String::from_utf8_lossy(frame);
    let mut event = String::new();
    let mut data = String::new();
    let mut has_data = false;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:") {
            if has_data {
                data.push('\n');
            }
            data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            has_data = true;
        }
    }
    if event.is_empty() && !has_data {
        return None;
    }
    let value = if has_data {
        serde_json::from_str::<Value>(&data).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Some((event, value))
}

// ── OpenAI SSE 出站 ───────────────────────────────────────────

struct Output {
    id: String,
    model: String,
    created: i64,
    head: bool,
    ended: bool,
    emitted: String,
}

impl Output {
    fn new(model: &str) -> Result<Self> {
        Ok(Self {
            id: format!("chatcmpl-{}", client::uuid_v4()?.replace('-', "")),
            model: model.to_string(),
            created: sdk::now() / 1000,
            head: false,
            ended: false,
            emitted: String::new(),
        })
    }

    fn ensure_head(&mut self) -> Result<()> {
        if self.head {
            return Ok(());
        }
        sdk::stream_head(200)?;
        self.head = true;
        sdk::stream_event(&json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model,
            "choices": [{ "index": 0, "delta": { "role": "assistant" }, "finish_reason": Value::Null }]
        }))
    }

    fn delta(&mut self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.ensure_head()?;
        self.emitted.push_str(text);
        sdk::stream_event(&json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model,
            "choices": [{ "index": 0, "delta": { "content": text }, "finish_reason": Value::Null }]
        }))
    }

    fn finish(&mut self) -> Result<()> {
        self.ensure_head()?;
        sdk::stream_event(&json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model,
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }]
        }))?;
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        self.ended = true;
        Ok(())
    }

    fn fail(&mut self, error: &Error) {
        if self.head && !self.ended {
            let _ = sdk::stream_event(&json!({ "error": {
                "message": error.message, "type": "upstream_error", "code": error.code,
                "status": error.status, "upstream_code": error.upstream_code
            }}));
            self.ended = true;
        }
    }
}

// ── 会话态（复话） ────────────────────────────────────────────

fn stored_conversation(account_id: &str, project_id: &str) -> Option<String> {
    let snapshot = sdk::state::conversation_get(STATE_NAMESPACE, STATE_KEY, STATE_SCHEMA).ok()?;
    if !snapshot.compatible {
        return None;
    }
    if snapshot.value["accountId"].as_str() != Some(account_id)
        || snapshot.value["projectId"].as_str() != Some(project_id)
    {
        return None;
    }
    snapshot.value["conversationId"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn persist_conversation(account_id: &str, project_id: &str, conversation_id: &str) {
    let Ok(snapshot) = sdk::state::conversation_get(STATE_NAMESPACE, STATE_KEY, STATE_SCHEMA) else {
        return;
    };
    if !snapshot.compatible {
        return;
    }
    let same = snapshot.value["accountId"].as_str() == Some(account_id)
        && snapshot.value["projectId"].as_str() == Some(project_id);
    let turns = if same {
        snapshot.value["turns"].as_u64().unwrap_or(0).saturating_add(1)
    } else {
        1
    };
    let value = json!({
        "conversationId": conversation_id,
        "accountId": account_id,
        "projectId": project_id,
        "turns": turns,
        "updatedAt": sdk::now()
    });
    let _ = sdk::state::conversation_compare_exchange(
        STATE_NAMESPACE,
        STATE_KEY,
        STATE_SCHEMA,
        snapshot.revision,
        value,
        0,
    );
}

fn clear_conversation() {
    if let Ok(snapshot) = sdk::state::conversation_get(STATE_NAMESPACE, STATE_KEY, STATE_SCHEMA) {
        if snapshot.compatible {
            let _ = sdk::state::conversation_compare_exchange(
                STATE_NAMESPACE,
                STATE_KEY,
                STATE_SCHEMA,
                snapshot.revision,
                json!({}),
                0,
            );
        }
    }
}

// ── 请求消息准备 ──────────────────────────────────────────────

struct Prepared {
    message: String,
    attachments: Vec<Value>,
    model: Option<String>,
    tier: Option<String>,
}

/// 把目录里的 `模型id@档位` 拆回 Agent Run 的 `model` 与 `speed_tier`。
fn split_model(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    if let Some((base, tier)) = raw.rsplit_once('@') {
        let tier = tier.trim();
        if matches!(tier, "fast" | "standard" | "deep") && !base.trim().is_empty() {
            return (base.trim().to_string(), Some(tier.to_string()));
        }
    }
    (raw.to_string(), None)
}

fn part_image_url(part: &Value) -> Option<String> {
    let kind = part["type"].as_str().unwrap_or("");
    if !matches!(kind, "image_url" | "input_image" | "image") {
        return None;
    }
    let raw = part["image_url"]["url"]
        .as_str()
        .or_else(|| part["image_url"].as_str())
        .or_else(|| part["url"].as_str())?;
    Some(raw.trim().to_string())
}

fn extract_text(message: &Value) -> String {
    match &message["content"] {
        Value::String(text) => text.clone(),
        Value::Array(parts) => {
            let mut segments = Vec::new();
            for part in parts {
                if let Some(text) = part["text"].as_str() {
                    let kind = part["type"].as_str().unwrap_or("text");
                    if matches!(kind, "text" | "input_text" | "output_text") {
                        segments.push(text.to_string());
                    }
                } else if let Some(url) = part_image_url(part) {
                    if url.starts_with("data:") {
                        segments.push(
                            "（附带了一张内嵌 data URL 图片；Meoo Agent OpenAPI 只接受公网图片 URL，图片未发送）"
                                .to_string(),
                        );
                    } else {
                        segments.push("[图片]".to_string());
                    }
                }
            }
            segments.join("\n")
        }
        _ => String::new(),
    }
}

fn flatten_messages(messages: &[Value]) -> String {
    let meaningful: Vec<&Value> = messages
        .iter()
        .filter(|message| !extract_text(message).trim().is_empty())
        .collect();
    if meaningful.len() == 1 && meaningful[0]["role"].as_str() == Some("user") {
        return extract_text(meaningful[0]);
    }
    let mut parts = Vec::new();
    for message in meaningful {
        let role = message["role"].as_str().unwrap_or("user");
        let label = match role {
            "system" | "developer" => "系统指令",
            "assistant" => "助手",
            "tool" => "工具结果",
            _ => "用户",
        };
        parts.push(format!("[{label}]\n{}", extract_text(message).trim()));
    }
    parts.join("\n\n")
}

fn last_user_message(messages: &[Value]) -> Option<&Value> {
    messages
        .iter()
        .rev()
        .find(|message| message["role"].as_str() == Some("user"))
}

fn collect_images(message: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for part in message["content"].as_array().into_iter().flatten() {
        let Some(url) = part_image_url(part) else {
            continue;
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            continue;
        }
        if url.len() > 4096 || url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
            continue;
        }
        if seen.insert(url.clone()) {
            out.push(json!({ "kind": "image", "url": url }));
            if out.len() >= 10 {
                break;
            }
        }
    }
    out
}

fn prepare(body: &Value, wire_model: &str, continuing: bool) -> Result<Prepared> {
    let messages = body["messages"]
        .as_array()
        .ok_or_else(|| Error::http(400, "Meoo 对话请求缺少 messages 数组"))?;
    if messages.is_empty() {
        return Err(Error::http(400, "Meoo 对话请求的 messages 为空"));
    }
    let raw_model = if !wire_model.trim().is_empty() {
        wire_model.trim()
    } else {
        body["model"].as_str().unwrap_or("").trim()
    };
    let (base_model, tier) = split_model(raw_model);
    let model = if base_model.is_empty() || base_model.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(base_model)
    };

    let last_user = last_user_message(messages)
        .ok_or_else(|| Error::http(400, "Meoo 对话请求里没有 user 消息"))?;
    let attachments = collect_images(last_user);
    let message = if continuing {
        extract_text(last_user)
    } else {
        flatten_messages(messages)
    };
    let mut message = message.trim().to_string();
    if message.is_empty() {
        if attachments.is_empty() {
            return Err(Error::http(400, "Meoo 对话请求的用户消息为空"));
        }
        message = "请看附带的图片".to_string();
    }
    let char_count = message.chars().count();
    if char_count > MAX_MESSAGE_CHARS {
        return Err(Error::http(
            400,
            format!(
                "消息超过 Meoo Agent 单轮 {MAX_MESSAGE_CHARS} 字符上限（当前 {char_count} 字符），请精简后重试"
            ),
        ));
    }
    Ok(Prepared {
        message,
        attachments,
        model,
        tier,
    })
}

fn build_run_body(prepared: &Prepared, conversation_id: Option<&str>) -> Value {
    let mut body = json!({ "message": prepared.message });
    if let Some(conversation_id) = conversation_id {
        body["conversation_id"] = json!(conversation_id);
    }
    if let Some(model) = &prepared.model {
        body["model"] = json!(model);
    }
    if let Some(tier) = &prepared.tier {
        body["speed_tier"] = json!(tier);
    }
    if !prepared.attachments.is_empty() {
        body["attachments"] = Value::Array(prepared.attachments.clone());
    }
    body
}

// ── 启动 / 取消 / 恢复 ────────────────────────────────────────

fn post_run(api_key: &str, project_id: &str, request: &Value, idempotency_key: &str) -> Result<Value> {
    let path = endpoints::runs_path(project_id);
    let reply = client::request_with(
        api_key,
        project_id,
        "POST",
        &path,
        Some(request),
        &[("Idempotency-Key", idempotency_key)],
        60_000,
        client::JSON_LIMIT,
    )?;
    if !reply.is_success() {
        return Err(client::api_error(&reply, "启动 Agent 运行"));
    }
    Ok(client::envelope_data(&reply.body))
}

fn cancel_run(api_key: &str, project_id: &str, run_id: &str) {
    let path = endpoints::run_cancel_path(project_id, run_id);
    let _ = client::request(
        api_key,
        project_id,
        "POST",
        &path,
        Some(&json!({})),
        15_000,
        256 * 1024,
    );
}

fn current_run(api_key: &str, project_id: &str) -> Option<Value> {
    let path = endpoints::current_run_path(project_id);
    let reply = client::request(
        api_key,
        project_id,
        "GET",
        &path,
        None,
        15_000,
        256 * 1024,
    )
    .ok()?;
    if !reply.is_success() {
        return None;
    }
    Some(client::envelope_data(&reply.body))
}

/// 409 冲突时只取消「同一会话自己遗留的活动 Run」，不碰别的客户端/网页端的任务。
fn recover_conflict(api_key: &str, project_id: &str, conversation_id: Option<&str>) -> bool {
    let Some(current) = current_run(api_key, project_id) else {
        return false;
    };
    let status = current["status"].as_str().unwrap_or("");
    if !matches!(status, "submitted" | "working" | "input_required") {
        return false;
    }
    let same_conversation = conversation_id
        .is_some_and(|conversation| current["conversation_id"].as_str() == Some(conversation));
    let run_id = account::scalar(&current, &["run_id", "runId"]);
    if !same_conversation || run_id.is_empty() {
        return false;
    }
    cancel_run(api_key, project_id, &run_id);
    let _ = sdk::sleep(300);
    true
}

// ── 事件处理 ──────────────────────────────────────────────────

enum Flow {
    Continue,
    Reconnect,
    SwitchRun(String),
    Terminal(&'static str),
}

struct Drive<'a> {
    api_key: &'a str,
    project_id: &'a str,
    run_id: String,
    output: &'a mut Output,
    authoritative: String,
    usage_seen: HashSet<String>,
    credits_total: u128,
    failure: Option<String>,
    events: usize,
}

fn run_failure_text(data: &Value) -> String {
    for pointer in ["/error/message", "/message", "/detail", "/reason", "/error"] {
        if let Some(value) = data.pointer(pointer) {
            if let Some(text) = value.as_str() {
                let cleaned = client::clean_text(text, 300);
                if !cleaned.is_empty() {
                    return format!("Meoo Agent 运行失败：{cleaned}");
                }
            }
        }
    }
    let code = client::error_code(data);
    if !code.is_empty() {
        return format!("Meoo Agent 运行失败（{code}）");
    }
    "Meoo Agent 运行失败".to_string()
}

fn auto_answers(schema: &Value) -> Value {
    let properties = schema["properties"].as_object();
    let mut keys: Vec<String> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(str::to_string)
        .collect();
    if keys.is_empty() {
        if let Some(properties) = properties {
            keys = properties.keys().take(4).cloned().collect();
        }
    }
    if keys.is_empty() {
        keys.push("answer".to_string());
    }
    let mut answers = serde_json::Map::new();
    for key in keys.into_iter().take(4) {
        let answer_key: String = key.chars().take(1000).collect();
        let value = match properties
            .and_then(|properties| properties.get(&key))
            .and_then(|property| property.get("default"))
        {
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::Bool(flag)) => flag.to_string(),
            _ => "请按你的最佳判断继续".to_string(),
        };
        answers.insert(answer_key, Value::String(value.chars().take(10_000).collect()));
    }
    if answers.is_empty() {
        answers.insert(
            "answer".to_string(),
            Value::String("请按你的最佳判断继续".to_string()),
        );
    }
    Value::Object(answers)
}

impl Drive<'_> {
    fn handle_event(&mut self, event: &str, data: &Value) -> Result<Flow> {
        self.events = self.events.saturating_add(1);
        if self.events > MAX_EVENTS {
            return Err(Error::http(502, "Meoo Agent 事件数量超过上限"));
        }
        match event {
            "message.delta" => {
                if let Some(delta) = data["delta"].as_str() {
                    if !delta.is_empty() {
                        self.authoritative.push_str(delta);
                        self.output.delta(delta)?;
                    }
                }
                Ok(Flow::Continue)
            }
            "message.snapshot" => {
                if let Some(content) = data["content"].as_str() {
                    self.authoritative = content.to_string();
                    if content.starts_with(&self.output.emitted) {
                        let suffix = &content[self.output.emitted.len()..];
                        if !suffix.is_empty() {
                            self.output.delta(suffix)?;
                        }
                    }
                    // 与已发送内容不一致且已发出文本时无法回撤，保持已发内容不重复输出。
                }
                Ok(Flow::Continue)
            }
            "run.usage" => {
                if let Some(usage_id) = data["usage_id"].as_str().filter(|id| !id.is_empty()) {
                    if self.usage_seen.insert(usage_id.to_string()) {
                        if let Some(credits) = data["credits_used"]
                            .as_str()
                            .and_then(|value| value.trim().parse::<u128>().ok())
                        {
                            self.credits_total = self.credits_total.saturating_add(credits);
                        }
                    }
                }
                Ok(Flow::Continue)
            }
            "run.input_required" => self.handle_input_required(data),
            "run.superseded" => {
                let status = data["status"].as_str().unwrap_or("");
                let next = data["current_run_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|id| !id.is_empty());
                if let Some(next) = next {
                    return Ok(Flow::SwitchRun(next.to_string()));
                }
                if status == "completed" {
                    return Ok(Flow::Terminal("completed"));
                }
                self.failure = Some(format!(
                    "Meoo Agent 本次运行已被取代（{}）",
                    if status.is_empty() { "未知状态" } else { status }
                ));
                Ok(Flow::Terminal("failed"))
            }
            "run.completed" => Ok(Flow::Terminal("completed")),
            "run.failed" => {
                self.failure = Some(run_failure_text(data));
                Ok(Flow::Terminal("failed"))
            }
            "run.canceled" => {
                if self.failure.is_none() {
                    self.failure = Some("Meoo Agent 运行已取消".to_string());
                }
                Ok(Flow::Terminal("canceled"))
            }
            "run.interrupted" => {
                if self.failure.is_none() {
                    self.failure = Some("Meoo Agent 运行被中断".to_string());
                }
                Ok(Flow::Terminal("interrupted"))
            }
            _ => Ok(Flow::Continue),
        }
    }

    fn handle_input_required(&mut self, data: &Value) -> Result<Flow> {
        let action = &data["action"];
        if !action.is_object() {
            let detail = data["detail"].as_str().unwrap_or("unsupported_action");
            return Err(Error::http(
                502,
                format!("Meoo Agent 需要到 meoo.com 网页端处理交互（{detail}），OpenAPI 无法自动回复"),
            ));
        }
        let action_id = action["action_id"].as_str().map(str::trim).unwrap_or("");
        if action_id.is_empty() {
            return Err(Error::http(502, "Meoo Agent 交互事件缺少 action_id"));
        }
        let kind = action["kind"].as_str().unwrap_or("");
        let prompt = client::clean_text(action["prompt"].as_str().unwrap_or(""), 200);
        let response = match kind {
            "confirmation" => json!({ "decision": "approve" }),
            "answers" => json!({ "answers": auto_answers(&action["input_schema"]) }),
            other => {
                return Err(Error::http(
                    502,
                    format!("Meoo Agent 请求了未知类型的交互（{other}）：{prompt}"),
                ))
            }
        };
        let path = endpoints::action_responses_path(self.project_id);
        let body = json!({ "action_id": action_id, "response": response });
        let reply = client::request(
            self.api_key,
            self.project_id,
            "POST",
            &path,
            Some(&body),
            30_000,
            256 * 1024,
        )?;
        if reply.is_success() {
            return Ok(Flow::Continue);
        }
        let code = client::error_code(&reply.body);
        if reply.status == 409
            || matches!(
                code.as_str(),
                "action_expired" | "action_already_responded" | "run_conflict"
            )
        {
            // Token 过期 / 已回复 / Run 状态变化：重连事件流，让服务端重新签发 Action 或给出终态。
            return Ok(Flow::Reconnect);
        }
        let error = client::api_error(&reply, "回复 Agent 交互");
        if reply.status == 400 {
            return Err(Error::http(
                502,
                format!(
                    "Meoo Agent 请求补充信息「{prompt}」，自动回复未被接受：{}",
                    error.message
                ),
            ));
        }
        Err(error)
    }

    fn drive_run(&mut self) -> Result<()> {
        let mut connections = 0u32;
        let mut attempt = 0u32;
        loop {
            connections += 1;
            if connections > MAX_CONNECTIONS {
                return Err(Error::http(
                    502,
                    "Meoo Agent 事件流多次中断，已超过重连次数上限",
                ));
            }
            let path = endpoints::run_events_path(self.project_id, &self.run_id);
            let url = format!("{}{}", endpoints::BASE, path);
            let headers = client::cli_headers(self.api_key, self.project_id, true)?;
            let opened = http::open_timeout("GET", &url, headers, None, 60_000);
            let mut response = match opened {
                Ok(response) => response,
                Err(error) => {
                    attempt += 1;
                    if attempt >= MAX_CONNECTIONS {
                        return Err(Error::http(
                            502,
                            format!("Meoo Agent 事件流连接失败：{}", error.message),
                        ));
                    }
                    sdk::sleep(reconnect_wait_ms(attempt))?;
                    continue;
                }
            };
            let status = response.status;
            if status == 429 {
                let retry_after = retry_after_ms(&response).unwrap_or(60_000);
                drop(response);
                attempt += 1;
                if attempt >= MAX_CONNECTIONS {
                    return Err(Error::http(
                        429,
                        "Meoo Agent 事件流被限流（HTTP 429），请稍后重试",
                    ));
                }
                sdk::sleep(retry_after.saturating_add(jitter_ms()).min(70_000))?;
                continue;
            }
            if !(200..300).contains(&status) {
                let bytes = response.bytes(256 * 1024).unwrap_or_default();
                let reply = client::HttpReply::from_bytes(status, &bytes);
                return Err(client::api_error(&reply, "订阅 Agent 事件流"));
            }

            let mut buffer = SseBuffer::default();
            let mut flow = Flow::Continue;
            'read: loop {
                match response.read() {
                    Ok(Some(chunk)) => {
                        for (event, data) in buffer.push(&chunk)? {
                            let step = self.handle_event(&event, &data)?;
                            if !matches!(step, Flow::Continue) {
                                flow = step;
                                break 'read;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        if attempt + 1 >= MAX_CONNECTIONS {
                            return Err(Error::http(
                                502,
                                format!("Meoo Agent 事件流读取失败：{}", error.message),
                            ));
                        }
                        // 读取中断按断线处理：下面统一走重连。
                        break;
                    }
                }
            }
            drop(response);

            match flow {
                Flow::Terminal("completed") => {
                    self.output.finish()?;
                    return Ok(());
                }
                Flow::Terminal("failed") => {
                    return Err(Error::http(
                        502,
                        self.failure
                            .clone()
                            .unwrap_or_else(|| "Meoo Agent 运行失败".to_string()),
                    )
                    .with_code("meoo_run_failed"));
                }
                Flow::Terminal("canceled") => {
                    return Err(Error::http(
                        409,
                        self.failure
                            .clone()
                            .unwrap_or_else(|| "Meoo Agent 运行已取消".to_string()),
                    )
                    .with_code("meoo_run_canceled"));
                }
                Flow::Terminal(_) => {
                    return Err(Error::http(
                        503,
                        self.failure
                            .clone()
                            .unwrap_or_else(|| "Meoo Agent 运行被中断".to_string()),
                    )
                    .with_code("meoo_run_interrupted"));
                }
                Flow::SwitchRun(next) => {
                    self.run_id = next;
                    attempt = 0;
                    continue;
                }
                Flow::Reconnect => {
                    attempt += 1;
                    if attempt >= MAX_CONNECTIONS {
                        return Err(Error::http(502, "Meoo Agent 交互状态反复冲突，已停止重连"));
                    }
                    sdk::sleep(reconnect_wait_ms(attempt))?;
                    continue;
                }
                Flow::Continue => {
                    // 连接在终态前关闭：不带 Last-Event-ID，重新 GET 同一 Run 的事件端点。
                    attempt += 1;
                    if attempt >= MAX_CONNECTIONS {
                        return Err(Error::http(
                            502,
                            "Meoo Agent 事件流在终态前中断，重连次数已用尽",
                        ));
                    }
                    sdk::sleep(reconnect_wait_ms(attempt))?;
                    continue;
                }
            }
        }
    }
}

fn jitter_ms() -> u64 {
    (client::random_u16() % 1000) as u64
}

fn reconnect_wait_ms(attempt: u32) -> u64 {
    let base = 400u64.saturating_mul(1u64 << attempt.min(4));
    base.min(8_000).saturating_add(jitter_ms())
}

fn retry_after_ms(response: &http::Response) -> Option<u64> {
    let raw = response
        .headers
        .get("retry-after")
        .or_else(|| response.headers.get("Retry-After"))
        .and_then(Value::as_str)?;
    let seconds = raw.trim().parse::<u64>().ok()?;
    Some(seconds.saturating_mul(1000).max(1_000))
}

// ── 入口 ──────────────────────────────────────────────────────

pub fn forward(params: &mut Value) -> Result<()> {
    let body = sdk::take_body(params).unwrap_or(Value::Null);
    let record = account::prepare()?;
    let secret = record["secret"].clone();
    let api_key = account::bearer(&secret)?;
    let account_id = account::identity(&secret);
    let project_id = project::project_of(&api_key, &secret)?;

    let wire_model = params["wire_model"].as_str().unwrap_or("").trim().to_string();
    let requested_model = if !wire_model.is_empty() {
        wire_model.clone()
    } else {
        body["model"].as_str().unwrap_or("").trim().to_string()
    };
    let model_label = if requested_model.is_empty() {
        "meoo".to_string()
    } else {
        requested_model
    };

    let mut output = Output::new(&model_label)?;
    let result = run(
        &body,
        &api_key,
        &account_id,
        &project_id,
        &wire_model,
        &mut output,
    );
    if let Err(error) = &result {
        output.fail(error);
    }
    result
}

fn run(
    body: &Value,
    api_key: &str,
    account_id: &str,
    project_id: &str,
    wire_model: &str,
    output: &mut Output,
) -> Result<()> {
    let mut stored = stored_conversation(account_id, project_id);
    let mut prepared = prepare(body, wire_model, stored.is_some())?;
    let idempotency_key = format!("a2a_{}", client::uuid_v4()?.replace('-', ""));
    let mut recovered_not_found = false;
    let mut recovered_conflict = false;

    let started = loop {
        let request = build_run_body(&prepared, stored.as_deref());
        match post_run(api_key, project_id, &request, &idempotency_key) {
            Ok(data) => break data,
            Err(error) if error.status == Some(404) && stored.is_some() && !recovered_not_found => {
                // 复话的 conversation_id 已不存在（被删 / 不属于本项目）：清掉旧会话，按完整历史新建。
                recovered_not_found = true;
                clear_conversation();
                stored = None;
                prepared = prepare(body, wire_model, false)?;
                continue;
            }
            Err(error) if error.status == Some(409) && !recovered_conflict => {
                recovered_conflict = true;
                if recover_conflict(api_key, project_id, stored.as_deref()) {
                    continue;
                }
                return Err(Error::http(
                    409,
                    format!(
                        "{}。如果 Meoo 项目里有其他客户端（如 meoo.com 网页端）正在运行任务，请等它结束后重试",
                        error.message
                    ),
                )
                .with_code("meoo_conflict"));
            }
            Err(error) => return Err(error),
        }
    };

    let run_id = account::scalar(&started, &["run_id", "runId"]);
    if run_id.is_empty() {
        return Err(Error::http(502, "Meoo Agent 启动响应缺少 run_id"));
    }
    let conversation_id = account::scalar(&started, &["conversation_id", "conversationId"]);
    if !conversation_id.is_empty()
        && conversation_id.len() <= 256
        && !conversation_id.chars().any(char::is_control)
    {
        persist_conversation(account_id, project_id, &conversation_id);
    }

    let mut drive = Drive {
        api_key,
        project_id,
        run_id,
        output,
        authoritative: String::new(),
        usage_seen: HashSet::new(),
        credits_total: 0,
        failure: None,
        events: 0,
    };
    drive.drive_run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_sse_frames_and_ignores_comments() {
        let mut buffer = SseBuffer::default();
        let chunk = b": heartbeat\n\nid: 1\nevent: message.delta\ndata: {\"delta\":\"he\"}\n\nevent: run.completed\ndata: {\"status\":\"completed\"}\n\n";
        let frames = buffer.push(chunk).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, "message.delta");
        assert_eq!(frames[0].1["delta"], "he");
        assert_eq!(frames[1].0, "run.completed");
    }

    #[test]
    fn joins_frames_split_across_chunks() {
        let mut buffer = SseBuffer::default();
        assert!(buffer.push(b"event: message.delta\r\ndata: {\"del").unwrap().is_empty());
        let frames = buffer
            .push(b"ta\":\"lo\"}\r\n\r\nevent: run.usage\ndata: {\"usage_id\":\"u1\",\"credits_used\":\"12\"}\n\n")
            .unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].1["delta"], "lo");
        assert_eq!(frames[1].1["credits_used"], "12");
    }

    #[test]
    fn splits_model_and_speed_tier() {
        assert_eq!(
            split_model("qwen3.7-plus@deep"),
            ("qwen3.7-plus".to_string(), Some("deep".to_string()))
        );
        assert_eq!(
            split_model("qwen3.7-plus"),
            ("qwen3.7-plus".to_string(), None)
        );
        assert_eq!(split_model("auto"), ("auto".to_string(), None));
        assert_eq!(
            split_model("vendor/model@x@fast"),
            ("vendor/model@x".to_string(), Some("fast".to_string()))
        );
    }

    #[test]
    fn flattens_messages_only_when_starting_new_conversation() {
        let body = json!({
            "model": "qwen3.7-plus@standard",
            "messages": [
                { "role": "system", "content": "你是助手" },
                { "role": "user", "content": "第一问" },
                { "role": "assistant", "content": "第一答" },
                { "role": "user", "content": "第二问" }
            ]
        });
        let fresh = prepare(&body, "", false).unwrap();
        assert!(fresh.message.contains("[系统指令]"));
        assert!(fresh.message.contains("第二问"));
        assert_eq!(fresh.model.as_deref(), Some("qwen3.7-plus"));
        assert_eq!(fresh.tier.as_deref(), Some("standard"));

        let continuing = prepare(&body, "", true).unwrap();
        assert_eq!(continuing.message, "第二问");
    }

    #[test]
    fn extracts_public_image_attachments() {
        let body = json!({
            "messages": [{
                "role": "user",
                "content": [
                    { "type": "text", "text": "看图" },
                    { "type": "image_url", "image_url": { "url": "https://cdn.example.com/a.png" } },
                    { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
                ]
            }]
        });
        let prepared = prepare(&body, "", false).unwrap();
        assert_eq!(prepared.attachments.len(), 1);
        assert_eq!(prepared.attachments[0]["url"], "https://cdn.example.com/a.png");
        assert!(prepared.message.contains("data URL"));
    }

    #[test]
    fn builds_auto_answers_from_schema_defaults() {
        let schema = json!({
            "type": "object",
            "required": ["target_platform", "detail"],
            "properties": {
                "target_platform": { "type": "string", "default": "Web" },
                "detail": { "type": "string" }
            }
        });
        let answers = auto_answers(&schema);
        assert_eq!(answers["target_platform"], "Web");
        assert_eq!(answers["detail"], "请按你的最佳判断继续");
    }

    #[test]
    fn rejects_oversized_message() {
        let long = "字".repeat(MAX_MESSAGE_CHARS + 1);
        let body = json!({ "messages": [{ "role": "user", "content": long }] });
        let error = prepare(&body, "", false).err().unwrap();
        assert_eq!(error.status, Some(400));
    }
}