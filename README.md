# Meoo 秒悟 × Agent2API 提供商插件

把阿里系应用构建 Agent **Meoo（秒悟，meoo.com）** 接入 Agent2API：**网页登录**（桌面内嵌窗口走阿里云 SSO 自动兑换 meoo.com 网页 Cookie，浏览器/手机面板粘贴网页 Cookie，均自动创建个人 `meoo_ak_` API Key，对话与每日签到都可用），或粘贴 `meoo_ak_` API Key + 网页 Cookie / 凭据文本；外置浏览器的**网页设备授权登录**作为仅 API Key 的备用方式。之后在 Agent2API 里直接用 Meoo 的模型与 Agent 对话（按原客户端会话续接）、查看模型与性能档位目录、积分用量，并用网页 Cookie 领取每日登录积分。

- 插件包：`dist/meoo-agent2api-0.1.2-wasm32-unknown-unknown.zip`（253,309 字节）
  SHA256：`408f73b6b14679e863a386a7d939193dad94854d81d473723ec574e8ef815345`
- 插件 ID：`meoo-agent2api`　provider：`meoo`　版本：**0.1.2**　许可：AGPL-3.0-only
  （开发期包 id 为 `agent2api-wasm-meoo`；因 Agent2API 社区收录清单禁止占用官方前缀 `agent2api-wasm-`，发布版改为 `meoo-agent2api`，provider id 不变）
- 形态：Agent2API 标准 **Provider Plugin（Rust → WASM，wasm32-unknown-unknown）**，符合 [官方插件开发文档](https://github.com/aimod-cc/Agent2API/blob/main/docs/plugin-development.md) 与 [Agent2Providers 编写指南](https://github.com/ProvidersPlugin/Agent2Providers/blob/main/docs/writing-provider-plugin.md)
- 上游：`https://meoo.com`（`wasm.json` 只声明这一个源）

## 导入

Agent2API → 插件 → 更多操作 → 从文件安装，选择：
`dist/meoo-agent2api-0.1.2-wasm32-unknown-unknown.zip`

也可用自定义插件源（见下方「发布与收录」）或 GitHub 仓库直装 `1720609125/meoo-agent2api`。

## 四种登录方式

1. **Meoo 网页登录（推荐，自动保存签到 Cookie）**（methodIndex 0，`type: oauth`，`browserMode: plugin`）
   - **桌面端内嵌窗口**：插件调 `GET /api/auth/login_url?edition=personal` 取阿里云 SSO 授权地址（`redirect_uri` 固定 `https://meoo.com/aliyunLogin`），内嵌窗口打开它；用户完成登录（阿里云账号密码 / 短信验证码 / 扫码）后，宿主在导航到 `/aliyunLogin?code=…&state=…` 前拦截回调并交给 `login.callback`；插件用一次性 `code` 自己请求 `/aliyunLogin`，从 `Set-Cookie` 取出 `oneday_sid` + `login_oneday_ticket` 网页 Cookie（不依赖宿主硬编码捕获，也不读取系统浏览器）。
   - **浏览器 / 手机面板（外置浏览器）**：宿主打开 `https://meoo.com/`，用户登录后按 F12 复制 meoo.com 的整行 Cookie（含 `oneday_sid` 与 `login_oneday_ticket`）粘贴到「授权码或令牌」手动回调框提交即可；插件同样自动换取 API Key，也可直接用方式 2 只贴 Cookie。
   - 拿到 Cookie 后插件用 `/api/v1/user/me` 校验身份，再复用原网页 `/cli/login` 的两步自动创建个人 API Key：`POST /api/v1/cli/auth/approve` 批准一个新会话 → 轮询 `GET /api/v1/cli/auth/session/<id>` 取回 `meoo_ak_`；
   - 保存的 secret 同时含 `apiKey`（对话）与 `webCookie`（每日签到，含 `oneday_sid` + `login_oneday_ticket`）；
   - 实现要点：`login.start` 阶段宿主不会给普通 Cookie 登录注入 `login` flow，因此本插件不使用 login scope 状态，把备注名 / 项目 urlId / SSO state 存进宿主 `session`（`sessions.v1`）；`wasm.json` 不声明 `login.callback.v1`，否则宿主会按交互式 OAuth 回调校验 URL 的 `state`，拒绝阿里云 SSO 的原始回跳与粘贴的整行 Cookie。
2. **Meoo API Key**（methodIndex 1，`type: api` 内联表单）
   - 填 `meoo_ak_` 开头的 API Key；可另填网页 Cookie（`oneday_sid` + `login_oneday_ticket`，每日签到用）与项目 urlId；
   - 在线校验身份 `/open/v1/cli-compat/account/identity` 并自动解析可用项目。
3. **导入凭据文本**（methodIndex 2）
   - 粘贴 `meoo_ak_` API Key、整行 Cookie，或含 `apiKey` / `webCookie` / `projectUrlId` 的 JSON。
4. **Meoo 网页设备授权登录（仅 API Key，无签到 Cookie）**（methodIndex 3，`type: oauth`，外置浏览器备用）
   - 插件 `POST https://meoo.com/api/v1/cli/auth/session` 创建授权会话，浏览器打开 `https://meoo.com/cli/login?session_id=<id>` 登录并确认授权；
   - 授权通过后拿到个人 `meoo_ak_` API Key；该方式只把 API Key 交给插件，浏览器里的网页 Cookie 不会离开浏览器，因此不能自动签到（需要签到时请用方式 1 或方式 2 补充 Cookie）。

> **关于 OAuth 跳转回调登录**：官方 CLI 公开客户端（`@aliyun-meoo/cli`，`meoo_app_tdWl…`，PKCE S256 + 本机回调 `/oauth/callback`）在 Meoo 授权服务器上只被允许申请 `cli.compat` scope，请求 `agent.run` / `agent.read` 会被授权页以「请求包含未授权的 scope」拒绝；只拿 `cli.compat` 换到的令牌调用 Agent OpenAPI 会被 403 拦下，不能用于对话。因此 0.1.2 不暴露该入口（`src/oauth.rs` 的授权 / 换码 / scope 探测 / 刷新代码保留，待 Meoo 给正式 OAuth Client 开放 Agent 权限后可直接启用，或改为可配置 `client_id`）。

## 能力

- **对话**：走官方 Agent OpenAPI —— `POST /open/v1/projects/{project}/agent/runs` 启动/续接 Run，`GET .../agent/runs/{run_id}/events` 订阅具名 SSE，翻译成 OpenAI chat 帧；支持 `run.input_required` → `agent/action-responses`、`run.usage` 去重累计、取消。
- **会话复话**：在宿主会话态（`meoo-runtime`）保存 `conversation_id`，同一会话后续轮次只发最新用户消息并带上它；首轮或会话失效时把完整历史折叠成一条消息新建会话。
- **原客户端指纹**：控制面与 Agent OpenAPI 请求头与官方 CLI 0.5.8 一致 —— `X-Meoo-Client: cli`、`X-Meoo-CLI-Version: 0.5.8`、`X-Meoo-Request-Id: cli_req_<uuid>`、`Authorization: Bearer …`、`OneDay-App-Id: <projectUrlId>`；网页端接口（Cookie 校验、每日登录积分）用 Chrome 136 UA / Referer 指纹。
- **模型与性能档位目录**：`GET .../agent/capabilities` 在线刷新，按 `speed_tier` 展开模型。
- **积分用量**：`/open/v1/cli-compat/account/points` 与 `entitlement`。
- **每日签到**：用账号绑定的网页 Cookie 调原 Web 前端链路 `GET /api/mc/entitlement/init` 领取每日登录积分，以接口回执确认到账（「Meoo 网页登录」账号自动带 Cookie；API Key 账号需填 Cookie；设备授权备用方式不含 Cookie，无法自动签到）。
- **错误归因**：401 → `meoo_auth`，403 → `meoo_forbidden`（含 scope 不足提示），429 → `meoo_rate_limited`（按受限规则冷却并切换账号）。

## 公开视图（踩坑记录）

宿主对账号 `public` 公开视图有官方键白名单，自定义键（如 `apiKeyTail` / `hasApiKey` / `hasWebCookie` / `projectUrlId` / `loginType` / `openid` / `scope`）会被判「插件公开视图包含受保护内容或字段类型无效」。当前公开视图只用已验证的官方键且全部为标量：
`name`、`uid`、`userId`、`tokenTail`、`hasToken`、`hasCredentials`、`hasAccessToken`、`hasRefreshToken`、`canRefresh`、`desktop`、`available`、`expiresAt`（OAuth 账号才带）。
单测强制断言不得出现白名单外的键与凭据明文。

## 构建

需要 Rust（含 `wasm32-unknown-unknown` 目标）：

```bash
./build.sh
# 或
cargo build --release --target wasm32-unknown-unknown
```

`Cargo.toml` 通过 Git 引用 `https://github.com/ProvidersPlugin/Agent2Providers`（`branch = "main"`）的 `agent2api-wasm-sdk`；`build.sh` 会把 `pack.json`、`wasm.json`、`meoo.wasm`、`assets/` 放到 ZIP 根层级并写出同名 `.sha256`。

单测（host 目标）：`cargo test`（45 项）。

## 发布与收录

- **版本 0.1.2**（2026-12-20）：修复 0.1.1 网页登录在浏览器/手机面板报「需要宿主桌面内嵌登录窗口」以及桌面端不会自动捕获 Cookie 的问题 —— 改为阿里云 SSO 回调（`/aliyunLogin`）由插件自己换 `Set-Cookie` 网页 Cookie；外置浏览器模式支持粘贴整行 Cookie；移除 `login.callback.v1` 避免宿主拒绝原始回调/Cookie；补 `sessions.v1` 并把登录上下文存入宿主 session（不再依赖 start 阶段不存在的 login flow 状态）。
- **版本 0.1.1**（2026-12-20）：修复网页登录账号无法签到 —— 「Meoo 网页登录」改为宿主内嵌官方登录窗口（`browserMode: plugin` + `sdk::cookie_login`）自动捕获 meoo.com 网页 Cookie，并用 Cookie 自动批准 CLI 授权会话换取 `meoo_ak_` API Key，同一账号同时保存 `apiKey` + `webCookie`；原设备授权登录保留为 methodIndex 3 备用入口。（0.1.2 已修复其依赖宿主硬编码捕获 Cookie 与 external 模式报错的问题。）
- **版本 0.1.0**（2026-12-19 首个公开版本）：网页设备授权登录 / API Key / 凭据文本导入、会话续接、模型目录、积分用量、每日签到。
- **GitHub**：`https://github.com/1720609125/meoo-agent2api`，最新 Release `v0.1.2` 附 `meoo-agent2api-0.1.2-wasm32-unknown-unknown.zip` 与同名 `.sha256`，仓库 Topics：`agent2api-plugin`（社区自动收录三件套：根目录清单 + 正式 Release 资产 + Topic）。
- **Gitee**：`https://gitee.com/agentmax/meoo-agent2api`，最新 Release `v0.1.2` 托管同一资产。
- **自定义插件源**：Agent2API → 插件 → 插件设置 → 插件源，填
  `https://gitee.com/agentmax/agent2api-plugin-source/raw/master/catalog.json`
  （`catalog.json` 已收录 `meoo-agent2api` 0.1.2）。

## 已验证 / 未验证

- 2026-12-19：网页设备授权登录（`/api/v1/cli/auth/session` → `meoo.com/cli/login` → approved 领取 `meoo_ak_` → 保存账号）已用真实 Meoo 账号实测**登录成功**。
- 设备授权创建会话 / 轮询 pending 的接口形态已实测；OAuth 公开客户端只能批 `cli.compat`、无法调用 Agent OpenAPI 已实测（授权页报错 + 403 探测）。
- `wasm.json` 的 `verified` 保持 `false`：对话 / 模型目录 / 积分 / 签到完整链路尚未完成真实账号全量验收。