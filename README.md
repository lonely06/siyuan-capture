<p align="center">
  <img src="assets/logo.png" alt="思源快记" width="260">
</p>

<h1 align="center">思源快记 · siyuan-capture</h1>

<p align="center">
  <strong>随处记录，归于思源。</strong><br>
  把微信、Telegram 与网页快记里的文字、链接和附件归档到自己的思源笔记。
</p>

思源快记是一个自托管服务：你从手机微信发给 ClawBot，或从 Telegram 发给自己的 Bot，服务将消息存入本地队列，再写到你选定的思源笔记本。也可以直接在管理后台写一条「随手快记」，不必绑定任何即时通讯渠道。

本项目是独立第三方开源工具，**不是思源笔记、腾讯微信或 Telegram 的官方产品**。采集程序不需要 OpenClaw 或 AI 模型；微信与 Telegram 渠道均通过出站 HTTPS 长轮询收取消息，不需要公网回调或为此做端口转发。

[快速部署](#快速部署) · [使用方式](#使用方式) · [备份与排错](#备份与排错) · [开发与贡献](#开发与贡献) · [安全与隐私](SECURITY.md)

## 能做什么

| 已支持 | 行为 |
| --- | --- |
| 微信文字、链接 | 普通文字与链接统一写入目标笔记本的当月文档（`YYYY-MM`），页内按 `## YYYY-MM-DD` 二级标题置顶，不抓取外部网页。 |
| 微信图片、语音、视频和普通文件 | 下载到本地暂存，再上传思源。语音尝试转为 WAV，转码失败时保留已下载的原始 SILK；微信已有的转写文字可随记录保留。 |
| 微信引用 | 保留可用的引用摘要；能匹配已存记录时尝试生成思源块引用。 |
| Telegram Bot | 官方 `getUpdates` 长轮询与独立 HTTP/HTTPS/SOCKS5 代理（不影响微信与内网思源直连），支持文本（含 `text_link` 还原）、多图相册合并、图片/文档/语音/音频/视频、转发与引用块关联，按 `from.id`（群组额外校验 `chat.id`）严格白名单放行；单文件受 Telegram 官方 Bot API 20 MiB 上限约束。 |
| 网页随手快记 | 登录后台，在首页录入文字和附件，进入同一个本地队列。 |
| 队列与维护 | 查看记录状态；确认不了写入结果时先核对原块，而不是立即再写一次。支持手动备份。 |

**尚未提供：** 独立采集 API、PWA/iOS 快捷指令和定时备份调度。

## 快速部署

准备好 **Docker 与 Compose 2.24.0 或更新版本**、**思源笔记 3.9.0 或更新版本**、思源 API Token，以及一个已打开的目标笔记本。思源快记容器必须能访问思源内核；使用微信渠道还需要能配对 ClawBot 的手机微信（绑定页面标注 8.0.70 或更新版本）和到微信服务的出站 HTTPS。

### 1. 选择启动方式

#### A. 使用发布镜像（推荐，不需要构建）

以已发布的 [v0.2.1](https://github.com/lonely06/siyuan-capture/releases/tag/v0.2.1) 为例。镜像为 `ghcr.io/lonely06/siyuan-capture:0.2.1`，支持 `linux/amd64` 和 `linux/arm64`。只需在新目录下载这个版本的部署文件，不必克隆源码。

```bash
mkdir siyuan-capture && cd siyuan-capture &&
  curl -fLO https://raw.githubusercontent.com/lonely06/siyuan-capture/v0.2.1/compose.yaml &&
  curl -fLO https://raw.githubusercontent.com/lonely06/siyuan-capture/v0.2.1/.env.example &&
  cp .env.example .env &&
  mkdir data
```

先看下面的「数据目录与网络」检查项，然后在该目录运行：

```bash
docker compose config -q &&
  docker pull ghcr.io/lonely06/siyuan-capture:0.2.1 &&
  docker image tag ghcr.io/lonely06/siyuan-capture:0.2.1 siyuan-capture:0.2.1 &&
  docker compose up -d --no-build --pull never
```

发布镜像被标记为 Compose 在该版本中使用的本地名称 `siyuan-capture:0.2.1`，不用改 `compose.yaml` 里的镜像或构建配置。`--no-build --pull never` 只使用已准备好的本地镜像，缺少镜像会报错，不会构建或拉取。升级时按 [Releases](https://github.com/lonely06/siyuan-capture/releases) 选择明确版本，使用匹配的 Compose 与镜像标签，保留现有 `data/`、`.env` 和定制的网络设置。

如需拉取最新正式版，运行 `docker pull ghcr.io/lonely06/siyuan-capture:latest`。只有最新正式版发布成功后才会更新 `latest`，预发布、补发旧版或重跑旧版均不会覆盖它。上面的 Compose 示例仍使用固定版本，方便回滚。

#### B. 导入离线镜像（部署机无法访问 GHCR）

在可联网的机器上取得上面同一版本的两个部署文件，并从 [v0.2.1 附件](https://github.com/lonely06/siyuan-capture/releases/expanded_assets/v0.2.1) 下载对应架构的离线镜像包及 `SHA256SUMS.txt`，再一起传到部署机。准备 `.env`、`data/` 和网络后，在同一目录运行（ARM64 把文件名里的 `amd64` 改为 `arm64`）：

```bash
asset=siyuan-capture_0.2.1_docker_linux_amd64.tar.gz
grep -F "  $asset" SHA256SUMS.txt | sha256sum -c - &&
  docker compose config -q &&
  docker load -i "$asset" &&
  docker image tag ghcr.io/lonely06/siyuan-capture:0.2.1 siyuan-capture:0.2.1 &&
  docker compose up -d --no-build --pull never
```

离线包只省去部署机下载镜像这一步；服务仍需访问思源，使用微信渠道仍需访问微信。

#### C. 从源码构建（用于开发或自定义）

```bash
git clone https://github.com/lonely06/siyuan-capture.git
cd siyuan-capture
mkdir -p data
cp .env.example .env
```

检查下方设置，再运行 `docker compose up -d --build`。此方式在本机编译；只是部署使用时优先选 A 或 B。

**数据目录与网络**

- [Compose](compose.yaml) 把 `./data` 挂载到容器的 `/data`。Linux 或飞牛 NAS 上使用持久存储空间，确保容器用户 `1000:1000` 可写。配置项见 [`.env.example`](.env.example)。
- 容器内的 `127.0.0.1` 指容器自己。思源也在 Docker 里时，把两者接到同一个 Docker 网络，再用 `http://siyuan:6806` 这类内网地址（以实际服务名为准）。跨主机时使用容器可访问的可信内网地址，不要把思源 API 暴露到公网。

### 2. 登录后台并连接思源

1. 在 Docker 宿主机打开 `http://127.0.0.1:8090`。管理端口默认绑定宿主机的回环地址。在 NAS 上部署时，从另一台电脑用 `ssh -N -L 8090:127.0.0.1:8090 用户名@NAS地址` 转发，再打开同一地址，不必把端口公开。使用 Docker Engine 28.0.0 之前的版本时，建议另外用宿主机防火墙保护此端口（[Docker 端口发布说明](https://docs.docker.com/engine/network/port-publishing/)）。
2. 如果未预设管理员密码，首次启动会在日志里显示初始化口令。用账号 `admin` 登录后，在 **队列与维护 → 修改管理员密码** 设置自己的密码。不要分享包含初始化口令的日志。

   ```bash
   docker compose logs siyuan-capture
   ```

3. 在 **思源与路由** 填入思源地址和 API Token，先点 **保存配置**，再点 **测试思源连接并拉取笔记本**。选择已打开的目标笔记本后，再次保存配置。可以使用 **一键初始化收集箱目录结构**，或保留你设置的路由。

### 3. 绑定微信或配置 Telegram 并验证第一条记录

在 **渠道管理** 中按需配置：

- **微信 ClawBot**：点击 **生成微信绑定二维码**，用手机微信扫码。如果手机要求安全 PIN，按界面提示在后台填写。默认发送者白名单只允许扫码绑定者。
- **Telegram Bot**：填入从 `@BotFather` 获得的 Bot Token（或通过 `SIYUAN_CAPTURE_TELEGRAM_TOKEN` / `*_FILE` 注入）、按需配置仅作用于 Telegram 的独立代理（`http://` / `https://` / `socks5://` / `socks5h://`），填写允许的数字用户 ID（`from.id`；群组需额外填写 `chat.id`），点击 **测试连接 (getMe)** 后启用长轮询。

先发一条不含隐私的测试文字，再到思源确认它出现在目标笔记本，并在 **队列与维护** 查看投递结果。只想验证思源写入时，可以先用首页 **随手快记**，不必配置外部渠道。

## 使用方式

直接发消息即可。想明确指定归档位置时，在微信里加上命令：

| 发给 ClawBot / Telegram | 用途 |
| --- | --- |
| 直接发文字、链接或附件 | 统一写入当月文档（`YYYY-MM`）的 `## YYYY-MM-DD` 二级标题正下方（最新置顶）。 |
| `/todo 检查备份` | 以思源任务列表（`* [ ]`）置顶写入当日标题下。 |
| `/doc 标题` 后换行写正文 | 在当月文档下创建独立子文档。 |
| `/status`、`/help` | 查看连接与队列状态，或查看帮助。 |

默认直接在所选笔记本下按月生成 `YYYY-MM` 文档，页内以 `## YYYY-MM-DD` 二级标题倒序置顶组织每日记录（单日记录同样最新置顶），可在后台按需设置可选父目录。媒体存在大小和暂存配额；附件格式不受支持、下载失败或超过限制时，请以队列中的实际结果为准。

## 备份与排错

```bash
# 查看服务日志，不要公开分享包含初始口令的输出
docker compose logs --tail=100 siyuan-capture

# 查看就绪状态（在可访问管理端口的机器上）
curl -i http://127.0.0.1:8090/health/ready

# 生成一致性归档，也可以从「队列与维护」触发
docker compose exec -T siyuan-capture /app/siyuan-capture backup
```

- **容器正常但没有收到笔记：** Docker 使用 `/health/live` 检查本地进程和 SQLite。`/health/ready` 检查目标思源笔记本，JSON 中的 `wechat_capture_ready` 与 `telegram_capture_ready` 分别反映对应渠道是否已启用并近期收到过轮询应答。两者都不能代替实际投递验证。
- **备份范围：** 归档写到 `/data/backups`，包含 SQLite 一致性快照和它所需的待处理附件。缺少必要附件时，不发布不完整的归档，也不轮转旧备份。备份不替代思源工作区本身的备份；把副本放到不同存储位置，并保护其中的凭据。配置了外部主密钥时，另行安全保存同一份密钥。
- **切换思源工作区：** 先在原工作区核对未决记录，再用新数据库和暂存目录接入新工作区。已与旧目的地绑定的未决任务不应复用；即使 URL 不变、背后更换了工作区，也应按此处理。同地址、同笔记本的 Token 轮换不受影响。

## 安全与隐私

微信与 Telegram 的消息和附件会经由对应平台服务器传输，不是端到端加密通道，不要发送私钥、助记词等敏感内容。思源 Token 拥有工作区权限，请限制后台和思源内核的访问范围。使用 HTTPS 反向代理时，可在配置中启用 `SIYUAN_CAPTURE_SECURE_COOKIE=true`。

建议通过 Docker Secrets 或环境变量提供外部 `SIYUAN_CAPTURE_MASTER_KEY`，保护 SQLite 中的可逆凭据。数据库和归档仍包含应用数据，应限制文件访问并对异地备份使用外部加密。详情与漏洞私密报告方式见 [SECURITY.md](SECURITY.md)。

## 开发与贡献

项目使用 Go 1.26.12 或更高版本、SQLite 和内嵌 HTML，不需要 Node 或独立前端构建。竞态测试需在支持 `-race` 的环境运行，并安装 C 编译器；生产二进制不依赖 Cgo。入口在 [`cmd/siyuan-capture`](cmd/siyuan-capture)，业务代码在 [`internal`](internal)，管理界面在 [`web`](web)。

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o /tmp/siyuan-capture ./cmd/siyuan-capture
```

欢迎提交 Issue 或 PR。报告问题时，建议附上版本、部署方式、预期与实际行为，以及经过脱敏的最小日志。测试使用本地模拟服务，不要连接真实微信账号或生产思源；协作约定见 [AGENTS.md](AGENTS.md)。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。随程序分发的 `silk.wasm` 来自 `idranme/silk-wasm@3.7.1`（MIT），`htmx.min.js` 来自 `htmx.org@2.0.4`（0BSD），遵循各自的许可证。
