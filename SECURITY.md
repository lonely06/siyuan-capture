# Security Policy（安全规范与隐私边界说明）

## 1. 安全设计原则

`siyuan-capture`（思源快记）遵循 **Security by Design**、**Fail-Closed（默认拒绝）** 与 **最小权限隔离** 原则：

1. **严格发送者白名单（Fail-Closed）**：微信 ClawBot 扫码绑定成功后，默认仅允许扫码主人本人（`ilink_user_id`）发送消息；Telegram Bot 严格校验数字用户 ID（`from.id`）白名单，群组场景额外强制校验 `chat.id`。白名单为空时拒绝全部入站消息；未授权消息**绝不落盘正文、绝不下载附件**，仅记录哈希化脱敏审计并推进轮询游标防止阻塞。
2. **思源高权限内核隔离**：思源笔记原生 `API Token` 拥有工作空间全局读写删与 `/api/network/proxy` 权限。建议将思源 `:6806` 严格封闭在 Docker 内部网络或本机回环，仅由 `siyuan-capture` 后端单向调用，后台界面绝不回显明文 Token。
3. **凭据分级保护（拒绝「伪加密」安全剧场）**：
   - **管理员登录密码**：无固定默认密码；首次启动生成一次性高熵引导口令（或读取环境变量），采用 **Argon2id**（`64 MiB / 3 iter / 2 threads`）单向加盐哈希存储；登录接口具备按 IP 与全局滑动窗口限流防爆破。
   - **可逆外部凭据（思源 API Token、微信 `bot_token` / `context_token`、Telegram `bot_token` / 代理认证地址）**：
     - 优先支持通过环境变量或 Docker Secrets（`*_FILE`）注入思源 Token 与 Telegram Token/代理（此时不写入 SQLite 数据库）。
     - 支持外部环境变量 `SIYUAN_CAPTURE_MASTER_KEY`（不存于 `/data` 数据卷）对 SQLite 内的可逆凭据启用 **AES-256-GCM（独立随机 Nonce + AAD 绑定）** 加密。
     - 若未配置 `SIYUAN_CAPTURE_MASTER_KEY`，服务诚实告知边界：数据库与备份包仅依赖 `0600` 文件权限与宿主机隔离，请对异地备份启用外部加密（如 Restic / Borg / GPG）。
4. **Web 安全与反注入**：
   - 会话 Cookie 强制 `HttpOnly; SameSite=Strict`（HTTPS 下自动启用 `Secure` 与 `__Host-` 前缀）。
   - 所有状态变更接口强制校验会话绑定 **CSRF Token** 及 `Origin` / `Sec-Fetch-Site` 请求头。
   - 全站下发严格 CSP（`default-src 'self'; script-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`（跨站不泄露 `Referer`，同时保证浏览器同源表单正常携带 `Origin`）。
   - 写入思源前转义用户正文中的 Kramdown `{:` 属性伪造、危险 HTML 标签、内联事件与 `javascript:`/`vbscript:`/`data:text/html`/`siyuan://` 伪协议。
5. **SSRF、恶意媒体与语音解压炸弹防护**：
   - 绝不主动抓取用户消息中的外部 URL。
   - 微信 API 与 CDN 媒体下载严格锁定 `*.weixin.qq.com` HTTPS 域名白名单，Telegram API 与文件下载严格锁定 `https://api.telegram.org`（独立代理模式下仅拨号管理员显式配置的代理端点，目标仍严格锁定 `api.telegram.org`；Telegram 直连模式仅额外兼容透明代理 TUN/OpenClash 常用的 `198.18.0.0/15` Fake-IP，仍依托 `api.telegram.org` 公共 CA 证书链校验），全仓强制 TLS 1.2+（严禁 `InsecureSkipVerify`），禁用 HTTP 重定向，自定义 Dialer 阻断所有私网/环回/链路本地/CGNAT IP 解析。
   - 暂存文件一律以随机 UUID 写入 `/data/staging/`（`0700`），流式校验单文件与总磁盘配额。
   - 微信 `.silk` 语音转码运行于纯 Go `wazero` WebAssembly 沙箱内，强制限制 **32 MiB 线性内存、3 秒执行超时、15 MiB 最大输出 PCM**，异常时安全降级保留原始 `.silk` 附件。
6. **全局日志脱敏**：结构化 JSON 日志器自动掩码 `Authorization`、`bot_token`、`local_token_list`、`context_token`、`aes_key`、`verify_code`、`qrcode`、Telegram `/bot<token>` 路径、代理 URL 用户凭据（`scheme://user:pass@`）及敏感 URL 参数。
7. **无 Shell 最小权限容器**：基于 `gcr.io/distroless/static-debian12:nonroot`，默认 `1000:1000`、`read_only: true`、`cap_drop: ["ALL"]`、`no-new-privileges:true`。

## 2. 诚实的隐私边界说明

- `siyuan-capture` **不包含任何遥测、统计、更新检查或外部 CDN 请求**（前端样式、图标与 `htmx.min.js` 均随二进制静态内嵌）。
- 但通过微信 ClawBot 或 Telegram Bot 发送给机器人的消息与附件，客观上需经由腾讯微信或 Telegram 官方服务器传输与暂存，**不属于端到端加密（E2EE）通信**；请勿通过即时通讯渠道发送助记词、私钥、银行卡密码等极高机密信息。

## 3. 漏洞报告

如发现安全漏洞，请勿直接公开提交包含利用细节的 Issue，请通过仓库 Security Advisory 私密通道或联系项目维护者负责任披露。
