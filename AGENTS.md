# 项目协作规范 (AGENTS.md)

本文件为 `siyuan-capture`（思源快记）仓库的 AI 编码代理（Codex / Antigravity / Claude / Hermes / Pi 等）协作规范，开始任务前须先行阅读并严格遵守。

---

## 1. 项目概览

- **项目定位与核心技术栈**：
  - 独立第三方、轻量级、自托管的多渠道思源笔记收集服务（MIT License，非思源笔记官方产品，亦非腾讯微信官方产品），聚焦单容器 Docker / NAS（如飞牛 fnOS）部署。
  - **语言与构建**：Go 1.26（`go.mod` 声明 `go 1.26.0`，`Dockerfile` 使用 `golang:1.26-bookworm`），`CGO_ENABLED=0` 纯静态单二进制，支持 `linux/amd64` 与 `linux/arm64` 交叉编译。
  - **Web 与前端**：标准库 `net/http`（Go 1.22+ 路由语法）+ `html/template` + `embed.FS`；纯服务端渲染（SSR）+ 内嵌本地 `htmx.min.js`（零前端构建链、零外部 CDN）。
  - **存储与核心依赖**：SQLite 3 WAL 模式（`modernc.org/sqlite` 纯 Go 驱动，单写连接 + 手写版本迁移）、`tetratelabs/wazero` WebAssembly 沙箱内嵌 `silk.wasm` 语音转码、`github.com/skip2/go-qrcode`、`golang.org/x/crypto`（Argon2id）。
  - **容器底座与兼容基线**：多阶段构建至 `gcr.io/distroless/static-debian12:nonroot`（无 `/bin/sh`，`1000:1000`，`read_only: true`，`cap_drop: ["ALL"]`）；目标思源笔记基线锁定 **SiYuan ≥ v3.9.0**。
  - **当前进度**：Phase 1（MVP：微信 ClawBot 全消息/媒体闭环、SQLite WAL 原子队列、思源 v3.9+ 幂等写入对账、SSR+HTMX 管理台与 Distroless 部署）已交付；Phase 2（Telegram Bot、`/api/v1/capture`、PWA）与 Phase 3（定时备份、双架构 CI）待分阶段推进，详见 `README.md`。
- **必读设计文档与核心入口**：
  - **共享入库文档**：`README.md`、`SECURITY.md`、`AGENTS.md`、`.env.example`、`Dockerfile`、`compose.yaml`。
  - **本机非跟踪调研资料**（`PROMPT.md`、`docs/`、`poc/` 已被 `.gitignore` 与 `.dockerignore` 忽略，仅供本机查阅，严禁入库）：`PROMPT.md`、`docs/research/conclusion.md`、`docs/research/architecture.md`、`docs/research/siyuan-api.md`、`docs/research/wechat-clawbot.md`、`docs/research/security.md`、`poc/README.md`。
  - **源码目录映射**：
    - `cmd/siyuan-capture/main.go`：单二进制入口，子命令为 `serve`、`healthcheck`、`backup`、`version`。
    - `internal/config/`：静态环境变量、`*_FILE` Docker Secrets 及 SQLite `RuntimeSettings` 定义与默认值。
    - `internal/security/`：AES-256-GCM `SecretBox`、Argon2id 密码哈希、登录滑动窗口限流、SSRF 防护与安全外部 HTTP 客户端、全局脱敏日志 `RedactingHandler`、单实例文件排他锁 `capture.lock`。
    - `internal/storage/`：SQLite WAL 单写库、内置顺序迁移（`migrations.go`）、单事务入队+游标推进（`queue.go`）、`VACUUM INTO` 一致性快照备份。
    - `internal/siyuan/`：SiYuan v3.9+ 公开 API 客户端、确定性块 ID 生成、Kramdown IAL 构造与用户输入防注入清洗。
    - `internal/media/`：微信 CDN 双格式 AES-128-ECB 流式解密、`/data/staging/` 随机文件名配额暂存、`wazero` + `silk.wasm` 语音沙箱转码。
    - `internal/channels/wechat/`：微信 ClawBot / iLink v3.0.1 协议客户端、交互式扫码 + PIN 二次校验状态机、长轮询监控与结果回复。
    - `internal/core/`：斜杠指令与路由规则（`router.go`）、可靠投递/幂等对账/指数退避重试 Worker（`worker.go`）及端到端集成测试。
    - `internal/web/`：SSR + HTMX 管理台、会话与 CSRF/Origin 校验、安全响应头与 `/health/live`、`/health/ready` 探针。
    - `web/`：`embed.FS` 静态资源（`web/static/`，含钉死 SHA-256 的 `silk.wasm` 与 `htmx.min.js`）与 HTML 模板（`web/templates/`）。
- **默认可修改路径与额外禁改路径**：
  - **默认可修改**：`cmd/`、`internal/`、`web/`、`go.mod`、`go.sum`、`Dockerfile`、`compose.yaml`、`.env.example`、`README.md`、`SECURITY.md`、`AGENTS.md`（若更新 `web/static/silk.wasm` 或 `web/static/htmx.min.js`，须同步核验许可证并更新 `web/embed.go` 中的 SHA-256 常量与 `README.md` 说明）。
  - **默认禁止修改或污染**：`.git/`、`data/`（本地运行状态、SQLite 库、`capture.lock`、`staging/`、`backups/`）、`.env` 及 `.env.*`、`secrets/`、构建与覆盖率产物（`/siyuan-capture`、`/bin/`、`/dist/`、`coverage.out`）；`assets/` 原始品牌图标未经确认不随意覆盖。
  - **本地非跟踪资料**：`PROMPT.md`、`docs/`、`poc/` 已被 `.gitignore` 与 `.dockerignore` 排除，严禁修改忽略规则或 `git add -f` 强行入库；`poc/` 仅为 Phase 0 一次性验证脚本，不属于正式业务代码或自动化测试套件。
- **项目专用验证与打包命令**：
  - 全量/定向测试与竞态检测：`go test -race ./...` 或 `go test -race ./internal/<pkg>/...`
  - 静态分析：`go vet ./...`
  - 纯静态单二进制构建（产物输出至 `/tmp`）：`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/siyuan-capture ./cmd/siyuan-capture`
  - 容器编排校验：`docker compose config`（镜像改动时按需执行 `docker build -t siyuan-capture:dev .`）
  - 改动规范检查：`git diff --check`
- **外部系统 / 数据库 / 账号特殊边界**：
  - 微信 ClawBot（`ilinkai.weixin.qq.com`、`novac2c.cdn.weixin.qq.com`）与思源内核（`:6806`）均属外部强副作用系统；自动化测试必须使用本地 `httptest` Mock（如 `wechat.NewTestClient`、`core.SiYuanClientFactory` 注入），禁止直连真实微信号或生产思源库。
  - 严禁引入微信 PC Hook、逆向协议或非 MIT 兼容/无开源许可证的第三方 SDK（如无许可证的 `minibear2021/wechat_clawbot_sdk`）。

---

## 2. 协作工作流与推进原则

- **先核实现状再动手**：开始修改前，必须先检查实际目录结构、既有配置、`docs/` 设计资料与 `git status`。不要假定环境已就绪，也绝对不要覆盖、回滚或删除工作区已有的未提交改动。
- **方案先行，多轮审查后实施**：
  - 涉及新功能（如 Phase 2/3 新渠道、HTTP 采集 API）、架构调整、重构、SQLite Schema 变更或跨模块改动时，默认**先出方案、暂不改代码**（方案统一落盘至本地非跟踪目录 `docs/<主题>/plan.md` 并逐步收敛为 `plan-final.md`）。
  - 复杂方案或高风险改动优先启用子 Agent 分工做**规格遗漏审查（Spec Review，对照业务目标与安全边界查遗漏和冲突）**和**质量风险审查（Quality Review，查事务/并发/幂等/死代码/回归隐患）**，由主 Agent 汇总闭环后再动手。
- **业务歧义先确认**：对于现有代码与证据无法确认、且会影响数据一致性或安全边界的业务规则，集中列出待确认项、推荐口径及不同选法的影响，等确认后再实施，禁止把猜测直接写成生产逻辑。
- **分阶段小步交付**：严格按当前任务或既定 Phase 范围执行，不顺手跨阶段扩张（例如修复 Phase 1 Bug 时不顺带引入 Phase 2 未确认功能），不重构无关模块。
- **工程优先级**：数据准确性与安全边界 > 稳定性与幂等防重 > 代码简洁与可维护性 > 性能优化与界面修饰。

---

## 3. 文件边界与最小改动（反过度设计）

- **复用优先，拒绝过度设计**：
  - 优先复用仓库既有核心原语：
    - SQLite 事务与持久化复用 `internal/storage.Store`（`writeMu` 单写连接封装）。
    - 可逆凭据加解密复用 `internal/security.SecretBox`，日志统一经 `slog` + `security.NewRedactingHandler`。
    - 外部公网请求复用 `security.NewSafeExternalHTTPClient` 及域名/私网 IP 校验；思源请求复用 `internal/siyuan.Client`、`SanitizeUserMarkdown`、`BuildInlineIAL`。
    - 媒体解密、转码与磁盘配额复用 `internal/media.Stager`；管理台鉴权与防护复用 `internal/web.Server.requireAuth`。
  - 保持**单进程模块化单体 + SQLite WAL + 无构建 SSR** 架构，严禁擅自引入 Redis、外部消息队列、重型 ORM、Node/Vite 前端打包流水线、Cgo 依赖或系统级二进制依赖（如 `ffmpeg`）。
  - 非必要不新增顶层目录、不增加冗余配置项、不引入无实际收益的抽象层。
- **构建产物与运行态隔离**：
  - 严禁手动修改或提交运行态目录（`data/`、`.env`、`*.db*`、`*.lock`、`*.tar.gz`）和构建输出目录；临时编译验证产物统一输出到 `/tmp`。
- **本地非跟踪资料边界**：
  - `PROMPT.md`、`docs/`、`poc/` 视作本机资料，可按需查阅或在本地落盘方案草稿，严禁修改 `.gitignore` / `.dockerignore` 将其强行纳入仓库或 Docker 构建上下文。需要长期随仓库共享的设计说明应更新到 `README.md`、`SECURITY.md`、本文件或代码注释。
- **依赖与死代码治理**：
  - 仅引入完成任务所必需且与 MIT 兼容的纯 Go 依赖，同步运行 `go mod tidy` 保持 `go.mod` 与 `go.sum` 整洁一致。
  - 及时清理无引用的死代码、废弃辅助函数与未使用的依赖；对用户明确要求保留的 UI 入口或后续阶段接口占位，未经允许不得擅自删除。
- **测试与脚本位置隔离**：
  - Go 单元与集成测试按标准约定放在对应包内（`*_test.go`，如 `internal/core/e2e_integration_test.go`），测试样本夹具放在对应包的 `testdata/`（如 `internal/media/testdata/`）。
  - 依赖真实思源实例或真实微信账号的联调脚本严禁混入 `cmd/`、`internal/` 或默认 `go test ./...` 路径，须与自动化单测彻底隔离并提供受控清理手段。

---

## 4. 证据驱动排错与反回归纪律

- **锁定已验证的关键不变量（Invariants）**：以下经过协议审计、PoC 或集成测试验证的核心设计，在无确凿新反证前**严禁擅自微调、叠加猜测性改动或静默回退**：
  1. **单实例与单写库**：进程启动必须持有 `/data/capture.lock` 文件排他锁；SQLite 固定 `WAL`、`synchronous=NORMAL`、`foreign_keys=ON`、`busy_timeout=5000` 及 `SetMaxOpenConns(1)`；严禁裸拷活动 WAL 库，在线备份必须经 `VACUUM INTO`。
  2. **单事务「入队 + 游标推进」**：渠道消息落盘（或未授权消息无正文审计）必须与 `channel_cursors` 游标推进在同一 SQLite 事务内原子提交（`IngestBatchAndAdvanceCursor`），杜绝崩溃漏收或重复卡死。
  3. **媒体优先抢救**：授权消息携带图片/语音/视频/文件时，须在收消息阶段立即流式下载、解密/转码并暂存至 `/data/staging/`（随机文件名、`0700` 权限、硬配额），不等待思源在线。
  4. **确定性块 ID 幂等写入与状态解耦**：发送前预生成并持久化 `YYYYMMDDhhmmss-xxxxxxx` 块 ID，通过内联 Kramdown IAL `{: id="..." custom-capture-id="..." custom-capture-source="..."}` 单次调用 `appendBlock`；超时或崩溃中断必须转入 `uncertain` 并仅通过 `/api/attr/getBlockAttrs` 对账，绝不盲目重复追加；`messages.status` 与 `messages.reply_status` 严格解耦，渠道回复失败绝不重放思源写入。
  5. **微信 ClawBot / iLink v3.0.1 协议契约**：`message_id` 等 64 位整数须经 `FlexID` 无损解析；CDN 密钥解密须同时兼容 `image_item.aeskey`（32 位 hex）、`media.aes_key`（Base64 16 字节或 Base64 32 位 hex）；`errcode=-14` 立即熔断停机并标记 `auth_expired`；`ret=-2` 识别为 24 小时被动回复窗口过期；支持 IDC 重定向与手机 PIN 码二次校验。
  6. **思源 v3.9+ 公开 API 契约**：严格仅调用公开文档接口（`/api/system/version`、`bootProgress`、`lsNotebooks`、`resolveDocPath`、`createDocByParent`、`asset/upload`、`appendBlock`、`getBlockAttrs`），严禁引入非公开接口（如 `getBlockInfo`）或易造成同名重复文档的 `createDocWithMd`；必须同时检查 HTTP 状态码、应用层 `code != 0` 及 `/api/asset/upload` 的 `errFiles`。
  7. **Wasm 语音沙箱与降级兜底**：启动时校验内嵌 `silk.wasm` 的钉死 SHA-256；`wazero` 沙箱强制限制 32 MiB 线性内存、3 秒超时、15 MiB 最大 PCM 输出；转码失败自动降级保留原始 `.silk` 附件绝不丢数据；`/static/*.wasm` 禁止对外 Web 访问。
  8. **Web 安全头与同源策略**：保持 `Referrer-Policy: same-origin`（避免同源表单提交出现 `Origin: null` 误拒）、严格 CSP（`script-src 'self'`）、`HttpOnly; SameSite=Strict` 会话 Cookie（HTTPS 下启用 `Secure` 与 `__Host-` 前缀）以及全部写操作的 Origin + CSRF Token 双重校验。
- **结论必须与证据闭环**：排查故障、协议异常或状态机问题时，先阅读脱敏日志、SQLite 状态或单测回放结果，明确区分**已证实事实**与**待验证假设**；实验结果与假设矛盾时立即停止原方向盲试，禁止凭空下结论。
- **先补失败复现测试再修主链路**：修复核心状态机、路由、协议解析、媒体解密或安全中间件 Bug 时，优先基于脱敏夹具或 `httptest` 构造可复现的回归测试，再实施最小修复并验证通过。

---

## 5. 技术栈与实现约定

### 5.1 通用代码、日志与注释

- **沟通与注释**：全程使用**简体中文**沟通和撰写方案（保留准确英文技术术语）。代码注释只写**设计意图、协议口径、并发/事务控制、边界条件与降级兜底**，不写复述代码的废话注释。
- **强类型与结构化解析**：使用显式 Go struct 和类型化错误（如 `siyuan.APIError`、`wechat.ErrStaleToken`），避免弱类型 `map[string]any` 泛滥或脆弱的字符串拼接支撑核心逻辑。
- **可观测与脱敏日志**：所有运行时日志统一走带 `security.NewRedactingHandler` 的 `slog.Logger`，关键错误记录可串联上下文（如 `message_id`、`account_id`、HTTP 状态码、脱敏后的错误摘要）；禁止在业务包中使用 `fmt.Print*` / `log.Print*` 绕过脱敏日志器（仅 `cmd/siyuan-capture/main.go` 首次一次性引导口令输出与 CLI 命令提示例外）。

### 5.2 Go 后端、SQLite 与内嵌资源

- **静态无 Cgo 约束**：严禁引入 Cgo 代码或依赖系统动态库的 Go 包，确保 `CGO_ENABLED=0` 原生交叉编译与 Distroless 无 Shell 镜像持续可用。
- **清晰分层与可测试性**：保持 `cmd/`（依赖装配与优雅停机顺序）→ `internal/web` & `internal/channels/*`（接入层）→ `internal/core`（路由与投递状态机）→ `internal/storage` / `internal/siyuan` / `internal/media` / `internal/security` / `internal/config` 的单向依赖；跨层协作通过轻量接口或工厂函数（如 `core.ReplySender`、`core.SiYuanClientFactory`）解耦。
- **SQLite 迁移与时间口径**：
  - 表结构变更仅允许在 `internal/storage/migrations.go` 中递增 `version` 追加向后兼容迁移，**严禁改写或删除已发布的迁移 SQL**。
  - 所有时间戳统一以 UTC `time.RFC3339Nano` 存库，仅在分日路由和页面展示时按 `RuntimeSettings.Timezone` 转换。
- **配置分层**：启动前必需的监听地址、目录、密钥、配额与日志级别走环境变量及 `*_FILE` Docker Secrets（新增时同步更新 `.env.example`）；运行时业务配置收口至 SQLite `settings` 表（`RuntimeSettings`），通过环境变量/Secret 注入的思源 Token 不落 SQLite。
- **内嵌静态资产**：前端静态文件与 `silk.wasm` 均通过 `web/embed.go` 打入二进制，确保完全离线可用；修改第三方内嵌资产时必须同步校验并更新钉死的 SHA-256 常量。

### 5.3 SSR + HTMX 管理后台

- **模板安全与零内联脚本**：全部页面使用 Go `html/template` 渲染，严禁将未清洗的用户数据转为 `template.HTML`；遵循全站 CSP（`script-src 'self'`），严禁在模板中编写内联 `<script>` 或 `onclick=` 等内联事件处理器。
- **写操作防护与交互风格**：所有写路由必须经 `Server.requireAuth` 保护并携带会话绑定 CSRF Token，正确处理 `HX-Request` 未登录时的 `HX-Redirect`；UI 延续紧凑、清晰、任务导向、可扫描的管理工具风格，做好状态徽标、空状态与明确错误反馈。

### 5.4 Docker 与 Distroless 交付

- 维持 `Dockerfile` 的多阶段静态构建与 `gcr.io/distroless/static-debian12:nonroot` 最小权限运行时（`USER 1000:1000`、`read_only: true`、`cap_drop: ["ALL"]`、`no-new-privileges:true`）。
- 容器健康检查固定使用内置 `/app/siyuan-capture healthcheck`（探活 `/health/live`，仅检测自身进程与本地 SQLite，不因外部思源/微信短暂离线触发容器重启风暴）；所有运行期写入严格限制在 `/data` 与 `/tmp`。

---

## 6. 安全红线与外部副作用管控

- **默认拒绝白名单（Fail-Closed）**：微信等入站渠道在白名单为空时拒绝全部消息；未授权发送者的消息**严禁落盘正文、严禁下载附件**，仅写哈希化脱敏审计并推进游标防止阻塞。
- **外部写操作门禁**：开发与自动化测试期间，对真实思源笔记与真实微信/Telegram 平台的写调用次数必须为零（统一 Mock）；需要真实联调时，仅在用户明确指示后连接隔离测试环境。管理后台绝不回显明文思源 API Token。
- **非幂等写请求防盲目重放**：思源 `appendBlock` 或附件上传遇到读超时、连接中断或响应未知时，**严禁触发通用 HTTP 自动重试**；必须持久化 `write_started` 与预生成块 ID 并转入 `uncertain`，经 `getBlockAttrs` 对账或后台人工核验闭环。
- **严禁 SSRF、注入与降级 TLS**：绝不主动抓取用户消息中的任意外部 URL；外部渠道请求锁定官方 HTTPS 域名白名单、禁用重定向并阻断所有私网/环回/链路本地/CGNAT IP；全仓严禁设置 `InsecureSkipVerify: true`（内网自签思源仅通过 `SIYUAN_CAPTURE_SIYUAN_CA_CERT_FILE` 信任指定 CA）；写入思源前必须经 `SanitizeUserMarkdown` 拦截 Kramdown `{:` 伪造、危险 HTML 与危险伪协议。
- **凭据诚实保护与零泄露**：绝不设置固定默认密码（首次启动一次性随机引导口令 + Argon2id 哈希存储）；可逆凭据仅在配置外部 `SIYUAN_CAPTURE_MASTER_KEY` 时启用 AES-256-GCM 加密，严禁编写自持硬编码密钥的“伪加密”；严禁在源码、日志、响应、文档或提交历史中泄露密码、Token、Cookie、`bot_token`、`context_token`、`aes_key`、`verify_code`、`qrcode` 或真实用户样本。推送公开仓库或制作镜像前必须复查无敏感文件混入。
- **登录态与扫码边界**：微信扫码配对、手机 PIN 码二次确认等交互必须由用户在可见界面完成，严禁伪造或尝试绕过官方校验机制。

---

## 7. 验证要求与交付汇报

- **按影响范围执行最小充分验证**：
  - **常规 Go 逻辑变更**：`go test -race ./internal/<受影响包>/...`（跨包或核心改动跑全量 `go test -race ./...`）与 `go vet ./...`。
  - **入口、依赖、内嵌资源或构建变更**：额外执行 `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/siyuan-capture ./cmd/siyuan-capture`（确认零 Cgo 静态编译通过且不污染工作区）。
  - **SQLite 迁移变更**：运行 `go test -race ./internal/storage/...` 覆盖全新建表与迁移幂等往返验证。
  - **容器配置变更**：执行 `docker compose config`（涉及 `Dockerfile` 改动且环境支持时验证镜像构建）。
  - **所有改动收尾**：执行 `git diff --check` 检查空白错误与冲突残留。
- **诚实说明验证边界**：若受限于离线沙箱、无 Go/Docker 执行权限或无真实微信/思源联调环境而无法完成部分验证，必须在回复中明确列出**已执行命令与结果、未覆盖范围、原因及上线前待核验项**，严禁虚构验证通过结论。

---

## 8. Git、提交规范与流程沉淀

- **Git 操作授权**：除非用户明确要求，否则不自动执行 `git commit`、`git push`、打 Tag、创建/合并/删除分支、改写历史或发布 Release；无实际文件变更时不创建空提交。
- **Commit Message 规范**（统一使用**中文**，采用“摘要 + 列表”格式）：
  ```text
  一句话概述本次核心变更
  - 具体最终有效改动 1
  - 具体最终有效改动 2
  ```
  - 第一行为本次改动的一句话摘要，紧接着用 `- ` 列表描述具体有效改动点，不在摘要与列表之间插入多余空行。
  - 只记录本次最终有效改动，不写过程性试错流水账。
  - 当提交信息含换行、反引号、括号等特殊字符时，优先使用 `git commit -F <临时文件>` 或单引号，禁止直接拼入双引号命令以防被 Shell 吞字。
- **版本号与发版检查**：发版或打版本 Tag（如 `v0.x.y`）前，须核对并同步更新以下版本声明，并附上简明中文 Release 说明：
  - `internal/config/config.go` 中的 `AppVersion`
  - `internal/channels/wechat/types.go` 中的 `ChannelVersionString` 与 `BotAgentString`
  - `Dockerfile` 中的 `org.opencontainers.image.version`
  - `compose.yaml` 中的 `image` 版本标签
- **固定流程沉淀**：后续跨会话反复执行的固定流程（如新渠道接入规范、隔离思源容器联调流程、双架构发版流程）应直接沉淀至本文件第 1 章或仓库对应单一事实来源文档，避免多份副本同步漂移。
