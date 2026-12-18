<p align="center">
  <img src="assets/logo.png" alt="siyuan-capture 思源快记" width="320">
</p>

<h1 align="center">siyuan-capture（思源快记）</h1>

<p align="center">
  <strong>随处记录，归于思源。</strong><br>
  A lightweight, self-hosted, multi-channel capture service for SiYuan Note.
</p>

> **独立第三方开源声明**：本项目为独立第三方开源工具（**MIT License**），**非思源笔记（SiYuan Note）官方产品，亦非腾讯微信官方产品**。

---

## 核心特性（Phase 1 / MVP 已交付）

- **零 OpenClaw、零 AI 模型、零公网端口转发**：通过腾讯官方 **微信 ClawBot / iLink v3.0.1** HTTPS 协议主动出站长轮询收发消息，无需公网 IP、DDNS、Webhook，亦严禁使用任何高风险微信 PC Hook 或逆向协议。
- **微信全消息与媒体类型高可靠闭环**：
  - **纯文本与 URL**：发即记，支持轻量斜杠指令（`/note`、`/todo`、`/link`、`/diary`、`/doc`、`/help`、`/status`）；绝不主动抓取外部网页（防 SSRF）。
  - **图片（`image_item`）与普通文件（`file_item`）**：自动兼容现网双格式 AES-128-ECB 密钥解码与配额校验，上传思源 `/assets/` 并保持图文关联。
  - **语音（`voice_item`，纯 Go Wasm 沙箱方案 3B）**：内置 `tetratelabs/wazero` WebAssembly 沙箱（32 MiB 内存上限 / 3 秒超时 / 15 MiB PCM 防解压炸弹）运行内嵌 `silk.wasm`（MIT），零 Cgo、零 `ffmpeg` 将微信 `.silk` 转为 `24kHz 16-bit .wav` 上传思源并生成 `<audio controls>` 在线可播放块（异常时自动降级保留原 `.silk` 绝不丢数据），同时提取微信原生 `voice_item.text` 转写文字与时长。
  - **视频（`video_item`）**：在可配置单视频配额（默认 50 MiB）内流式解密 `.mp4` 上传思源并生成 `<video controls>` 预览块。
  - **引用消息（`ref_msg`）**：支持内联引用摘要及本地近期 `svr_id` 到思源块引用 `((block_id "原记录"))` 自动关联。
  - **交互式扫码与手机 PIN 码二次校验**：Web 后台本地生成二维码（`go-qrcode`，绝不外泄链接），支持 IDC 重定向（`scaned_but_redirect`）、手机 PIN 码弹窗回填（`need_verifycode` / `confirmed_but_need_verifycode`）、`errcode=-14` 失效立即熔断。
- **思源笔记可靠写入（基线 SiYuan ≥ v3.9.0）**：
  - 严格仅调用公开 API：`/api/system/version`、`/api/system/bootProgress`、`/api/notebook/lsNotebooks`、`/api/filetree/resolveDocPath`、`/api/filetree/createDocByParent`、`/api/asset/upload`、`/api/block/appendBlock`、`/api/attr/getBlockAttrs`。
  - **单事务入队与游标推进 + 确定性块 ID 幂等对账**：发送前预生成 `YYYYMMDDhhmmss-xxxxxxx` 块 ID 并持久化，经内联 Kramdown IAL 单次原子写入；遇超时/崩溃重启通过 `getBlockAttrs` 精确对账，绝不盲目重复追加；微信回复状态与笔记写入状态严格解耦。
- **极致轻量与安全加固**：
  - Go 1.26 `CGO_ENABLED=0` 纯静态单二进制（含内嵌模板、本地 `htmx.min.js`、品牌派生图标与 `silk.wasm`），多阶段构建至 `gcr.io/distroless/static-debian12:nonroot`（无 `/bin/sh`，`read_only: true`，`cap_drop: ["ALL"]`，默认 `1000:1000` 完美对齐 `b3log/siyuan` 与飞牛 NAS `fnOS` 权限）。
  - SQLite 3 WAL 单写连接 + `VACUUM INTO` 在线一致性快照备份。

---

## 快速部署（Docker Compose / 飞牛 NAS fnOS）

### 1. 准备数据目录与配置

```bash
mkdir -p ./data
cp .env.example .env
```

> 飞牛 NAS（fnOS）建议将数据目录放在存储空间（如 `/vol1/1000/docker/siyuan-capture/data`）而非系统盘，并保持属主为 `1000:1000`。

### 2. 启动容器

```bash
docker compose up -d --build
```

### 3. 获取一次性初始引导口令并登录后台

首次启动不会使用固定默认密码，请查看容器日志获取一次性随机引导口令：

```bash
docker logs siyuan-capture
```

浏览器访问 `http://127.0.0.1:8090`（局域网/WireGuard 访问请在 `compose.yaml` 中显式绑定指定内网 IP），使用 `admin` 与日志中的引导口令登录，并在「队列与维护」中修改为个人密码。

### 4. 配置思源与微信 ClawBot

1. 进入 **思源与路由**：填写思源内网地址（如同 Docker 网络的 `http://siyuan:6806`）与思源 `API Token`（单向保存绝不回显），点击「测试思源连接并拉取笔记本」，选择目标笔记本并保存，可一键初始化默认收集箱目录结构。
2. 进入 **渠道管理**：点击「生成微信绑定二维码」，使用手机微信（≥ 8.0.70）扫码确认；若手机屏幕显示安全 PIN 码，在页面自动弹出的输入框中回填即可完成绑定。绑定成功后自动将扫码本人 `ilink_user_id` 设为唯一白名单，开始接收消息！

---

## 常用维护命令

```bash
# 查看健康状态（内置 healthcheck 子命令，无需容器内安装 curl）
docker inspect --format '{{.State.Health.Status}}' siyuan-capture

# 在线一致性备份（SQLite VACUUM INTO + 待处理暂存附件打包，严禁裸拷活动 WAL 库）
# 也可直接在管理后台「队列与维护」一键触发
docker exec siyuan-capture /app/siyuan-capture backup
```

- 备份按 SQLite 快照本身确定未完成附件；快照所需暂存文件缺失时，备份会失败且不会发布不完整归档。思源工作区仍需单独保护；启用外部加密主密钥时，密钥须与归档分开妥善保管。
- `/health/live` 只检查进程和本地 SQLite，供 Docker 使用。`/health/ready` 检查目标思源笔记本已开启；其中 `wechat_capture_ready` 还要求微信轮询近期确实收到过回应。就绪不等于已验证某条消息投递。
- 试点转正式时，先在原思源核对未决任务，或为新工作区使用独立的数据库与暂存目录，不要复用旧队列。尚有远端状态或写入在途时不允许切换思源地址/笔记本；同一目的地可以轮换 Token。相同 URL 背后的服务被替换时，应用不能仅凭地址识别新旧工作区，同样应使用独立队列。

---

## 安全与隐私边界

详见 [SECURITY.md](SECURITY.md)。

- 无任何遥测、统计或外部 CDN 请求；离线局域网可完整加载管理后台。
- 微信消息与媒体客观上经由腾讯微信官方服务器传输，不属于端到端加密（E2EE），请勿用于收集私钥、助记词等极高机密信息。
- 建议配置外部 `SIYUAN_CAPTURE_MASTER_KEY` 环境变量（不落入 `/data` 卷）以对 SQLite 内可逆会话凭据启用 AES-256-GCM 加密。

---

## 开发路线（Roadmap）

- [x] **Phase 0**：技术调研、协议源码审计与 PoC 实证
- [x] **Phase 1 (MVP)**：Go 1.26 静态单二进制、SQLite WAL 原子队列、思源 v3.9+ 公开 API 与确定性块 ID 对账、微信 ClawBot 扫码/PIN/长轮询/全类型媒体（含 `wazero` SILK→WAV 语音沙箱转码与原生转写）、SSR + HTMX 安全后台与 Distroless Docker 部署
- [ ] **Phase 2**：Telegram Bot（独立 SOCKS5/HTTP 代理与 20 MB 拦截）、`/api/v1/capture` 幂等采集 API、移动端 PWA 快记页与 iOS 快捷指令模板
- [ ] **Phase 3**：定时备份调度、自动化双架构（`linux/amd64` + `linux/arm64`）CI 与漏洞门禁

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。静态内嵌的第三方组件遵循其各自宽松开源协议：
- `silk.wasm`（源自 `idranme/silk-wasm@3.7.1`，MIT License）
- `htmx.min.js`（源自 `htmx.org@2.0.4`，Zero-Clause BSD License）
