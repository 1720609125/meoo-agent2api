//! Meoo（秒悟）上游地址与请求常量。
//!
//! 全部走同源 `https://meoo.com`：
//! - 控制面 `cli-compat` 与官方 Agent OpenAPI `/open/v1/...`：API Key（`meoo_ak_`）
//!   + 官方 CLI 的请求指纹头（`X-Meoo-*`、`OneDay-App-Id`）；
//! - 网页会话接口（Cookie 校验、每日登录积分）：meoo.com 网页端同款浏览器指纹头。

pub const PROVIDER_ID: &str = "meoo";

/// 上游站点源（wasm.json 的 origins 只声明这一个源）。
pub const BASE: &str = "https://meoo.com";

/// 官方 CLI（@aliyun-meoo/cli）版本，原样放进 `X-Meoo-CLI-Version`。
pub const CLI_VERSION: &str = "0.5.8";

/// 网页端 Chromium 指纹（与 meoo.com 网页请求一致）。
pub const WEB_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";
pub const WEB_REFERER: &str = "https://meoo.com/";

/// 控制面：账号身份（name / user_id / project_url_id）。
pub const IDENTITY_PATH: &str = "/open/v1/cli-compat/account/identity";
/// 控制面：项目列表 / 创建项目。
pub const PROJECTS_PATH: &str = "/open/v1/cli-compat/projects";
/// 控制面：积分账户（只读）。
pub const POINTS_PATH: &str = "/open/v1/cli-compat/account/points";
/// 控制面：权益（只读，含 dailyLoginGranted）。
pub const ENTITLEMENT_PATH: &str = "/open/v1/cli-compat/account/entitlement";

/// 网页会话：当前登录用户（校验 Cookie）。
pub const WEB_ME_PATH: &str = "/api/v1/user/me";
/// 网页登录：生成阿里云 SSO 授权地址（`data.loginUrl`，回调固定为 `/aliyunLogin`）。
pub const WEB_LOGIN_URL_PATH: &str = "/api/auth/login_url?edition=personal";
/// 网页登录：阿里云 SSO 登录完成后的固定回调路径。
pub const WEB_ALIYUN_CALLBACK_PATH: &str = "/aliyunLogin";
/// 网页会话：初始化 + 当日登录积分发放（原 Web 前端同款入口）。
pub const WEB_ENTITLEMENT_INIT_PATH: &str = "/api/mc/entitlement/init";

/// 官方 CLI 的 OAuth 公开客户端（`@aliyun-meoo/cli` `dist/lib/oauth.js`，生产环境 meoo.com）。
pub const OAUTH_CLIENT_ID: &str = "meoo_app_tdWlRbpvAxN1EjmZ8XICxdTh";
/// 官方 CLI 公开客户端只被允许申请 `cli.compat`（请求 agent.run / agent.read 会被
/// 授权页以「请求包含未授权的 scope」拒绝；CLI `MEOO_CLI_SCOPES = ['cli.compat']`）。
/// 登录后由 `oauth::probe_agent_scope` 探测该令牌能否调用 Agent OpenAPI。
pub const OAUTH_SCOPE: &str = "cli.compat";
/// OAuth 授权页（必须顶层浏览器打开，会跳阿里云 SSO）。
pub const OAUTH_AUTHORIZE_PATH: &str = "/oauth/authorize";
/// OAuth 换码 / 续期（公开客户端 PKCE，表单提交，无 client_secret）。
pub const OAUTH_TOKEN_PATH: &str = "/oauth/token";
/// 本机回调路径（与官方 CLI `CALLBACK_PATH` 一致）。
pub const OAUTH_CALLBACK_PATH: &str = "/oauth/callback";
/// 网页设备授权（个人 AK）：创建 / 轮询授权会话；授权页 `https://meoo.com/cli/login?session_id=…`。
pub const DEVICE_SESSION_PATH: &str = "/api/v1/cli/auth/session";
/// 网页会话：已登录的 meoo.com 浏览器批准 CLI 授权会话（原 `/cli/login` 页面同款接口，
/// 需要 `oneday_sid` + `login_oneday_ticket` Cookie）。
pub const DEVICE_APPROVE_PATH: &str = "/api/v1/cli/auth/approve";

/// OpenAPI：Agent 能力（模型 / 性能档位 / 默认值）。
pub fn capabilities_path(project: &str) -> String {
    format!("/open/v1/projects/{}/agent/capabilities", encode_segment(project))
}

/// OpenAPI：启动或续接一次 Agent Run。
pub fn runs_path(project: &str) -> String {
    format!("/open/v1/projects/{}/agent/runs", encode_segment(project))
}

/// OpenAPI：订阅某次 Run 的 SSE 事件流。
pub fn run_events_path(project: &str, run_id: &str) -> String {
    format!(
        "/open/v1/projects/{}/agent/runs/{}/events",
        encode_segment(project),
        encode_segment(run_id)
    )
}

/// OpenAPI：取消某次 Run。
pub fn run_cancel_path(project: &str, run_id: &str) -> String {
    format!(
        "/open/v1/projects/{}/agent/runs/{}/cancellations",
        encode_segment(project),
        encode_segment(run_id)
    )
}

/// OpenAPI：当前或最近一次 Run（页面刷新恢复）。
pub fn current_run_path(project: &str) -> String {
    format!("/open/v1/projects/{}/agent/runs/current", encode_segment(project))
}

/// OpenAPI：回复 run.input_required 的 Action。
pub fn action_responses_path(project: &str) -> String {
    format!("/open/v1/projects/{}/agent/action-responses", encode_segment(project))
}

/// 路径段百分号编码：只保留 RFC 3986 unreserved 字符。
pub fn encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_path_segments() {
        assert_eq!(encode_segment("event-signup-demo"), "event-signup-demo");
        assert_eq!(encode_segment("a b/c?d"), "a%20b%2Fc%3Fd");
    }

    #[test]
    fn builds_openapi_paths() {
        assert_eq!(
            run_events_path("demo", "run_01"),
            "/open/v1/projects/demo/agent/runs/run_01/events"
        );
        assert_eq!(
            capabilities_path("demo"),
            "/open/v1/projects/demo/agent/capabilities"
        );
    }
}