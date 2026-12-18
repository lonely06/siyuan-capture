# AGENTS.md

## 项目信息

- **定位与技术栈**：`siyuan-capture`（思源快记，MIT），独立第三方轻量自托管多渠道思源笔记收集服务（Phase 1 微信 ClawBot 闭环已交付，目标基线 SiYuan ≥ v3.9.0）。纯静态无 Cgo Go 1.26 单二进制（`cmd/siyuan-capture`、`internal/*`、`web/` `embed.FS`），标准库 `net/http` + `html/template` + 本地 `htmx.min.js`（零前端构建链/零 CDN），SQLite 3 WAL 单写库（`modernc.org/sqlite` + `internal/storage/migrations.go` 顺序迁移），`tetratelabs/wazero` + 内嵌 `silk.wasm` 语音沙箱转码，多阶段构建至 `gcr.io/distroless/static-debian12:nonroot`（`1000:1000`，`read_only: true`）。
- **常用验证命令**：
  - 静态检查与竞态测试（宿主无本地 `go` 时在 `golang:1.26.12-bookworm` 容器内只读挂载 `/src` 执行）：`go vet ./...`、`go test -race -count=1 ./...`
  - 纯静态编译（产物放 `/tmp`）：`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/siyuan-capture ./cmd/siyuan-capture`
  - 容器与改动检查：`docker compose config -q`、`docker build`、`git diff --check`
- **项目专属边界**：
  - **目录与内嵌资产**：`PROMPT.md`、`docs/`、`poc/`、`data/`、`.env*`（除 `.env.example`）与 `secrets/` 为本地非跟踪资料或运行态，严禁放宽忽略规则或 `git add -f` 入库；不随意覆盖 `assets/` 原图；更新 `web/static/silk.wasm` 或 `htmx.min.js` 须同步核验许可证并更新 `web/embed.go` 钉死的 SHA-256。
  - **外部系统与协议契约**：自动化测试一律使用 `httptest` 本地 Mock，禁止直连真实微信号或生产思源库；思源严格仅调用 v3.9+ 公开 API（严禁 `getBlockInfo` 与 `createDocWithMd`），并同时检查 HTTP 状态码、`code != 0` 与 `/api/asset/upload` 的 `errFiles`；微信严禁 PC Hook/逆向或无许可证 SDK，保持 iLink v3.0.1 契约（`FlexID` 64 位整数无损解析、双格式 AES-128-ECB CDN 解密、`errcode=-14` 立即熔断停机、`ret=-2` 识别 24h 回复窗口过期）。
  - **一致性与禁止盲目重试**：单实例 `/data/capture.lock` + SQLite WAL 单写连接（在线备份仅走 `VACUUM INTO`，严禁裸拷活动 WAL 库；时间戳统一用定宽 UTC 纳秒格式；迁移只追加新版本不改旧 SQL）；消息入队与游标推进单事务提交；媒体先下载解密暂存再等思源；`appendBlock` 预生成确定性块 ID 并经内联 IAL 单次写入，超时/中断**严禁通用 HTTP 自动重试**，必须转 `uncertain` 仅经 `/api/attr/getBlockAttrs` 校验 `custom-capture-id` 对账；`messages.status` 与 `reply_status` 严格解耦。
  - **安全红线**：入站默认拒绝白名单（未授权不落盘正文与附件）；绝不抓取用户消息中的外部 URL，外部请求锁定官方 HTTPS 域名白名单 + 禁重定向 + 禁私网 IP；全仓严禁 `InsecureSkipVerify: true`；写入思源须经 `SanitizeUserMarkdown`；运行时日志统一经 `slog` + `security.NewRedactingHandler`，后台绝不回显思源 Token，严禁硬编码密钥“伪加密”；Web 维持 `Referrer-Policy: same-origin`、`script-src 'self'`（零内联脚本）、Origin + CSRF 双校验及禁止 `/static/*.wasm` 与目录列举；Wasm 沙箱维持 32 MiB 内存 / 3s 超时 / 15 MiB PCM 上限与 `.silk` 降级兜底。
  - **发版版本同步**：打 Tag 前同步核对 `internal/config/config.go`（`AppVersion`）、`internal/channels/wechat/types.go`（`ChannelVersionString`、`BotAgentString`）、`Dockerfile`（`org.opencontainers.image.version`）与 `compose.yaml`（`image`）。

## 协作与开发约定

- **语言与注释**：全程简体中文沟通与注释；注释只写设计意图、协议口径、边界条件与降级兜底，不解释代码本身。
- **推进节奏**：需求明确的小改动直接实施并跑最小验证；涉及新阶段功能（如 Phase 2/3）、跨模块重构、SQLite Schema 变更、业务口径有歧义，或涉及真实思源/微信联调等外部副作用时，先给简明方案（复杂方案可落本地 `docs/<主题>/plan.md`）或做只读预检，确认后再动手。
- **工程品味**：克制改动范围，优先复用既有原语（`storage.Store`、`security.SecretBox`/`RedactingHandler`/`NewSafeExternalHTTPClient`、`siyuan.Client`、`media.Stager`、`web.Server.requireAuth`），保持单进程单体 + 无 Cgo + 无前端构建链，拒绝引入 Redis/ORM/Cgo/`ffmpeg` 等过度设计；经实测验证的协议与状态机不变量，无确凿反证不擅自微调；第三方 API 失败日志须保留状态码与脱敏后的原始错误摘要。
- **验证与汇报**：按影响面执行最小充分验证，受环境限制未覆盖的项如实说明，不虚构通过结论。
- **Git 提交**：仅在明确要求时执行 `commit` / `push` / 打 Tag；Commit Message 统一使用中文“摘要 + 列表”（摘要与列表间不加空行，只写最终有效改动，含特殊字符时优先 `git commit -F` 防吞字）：
  ```text
  一句话概述本次核心变更
  - 具体最终有效改动 1
  - 具体最终有效改动 2
  ```
