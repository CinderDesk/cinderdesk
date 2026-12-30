<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**纯 Rust 单二进制 RustDesk 服务器（`hbbs` + `hbbr`）、企业级控制平面与内置零插件浏览器远程桌面控制台。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#概述)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#国际化-i18n)

<p>
  <a href="../README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

<p>
  <a href="#快速开始">快速开始</a> •
  <a href="#文档">文档</a> •
  <a href="#网络端口与防火墙">端口与防火墙</a> •
  <a href="#连接第一台-rustdesk-客户端">客户端配置</a> •
  <a href="#环境变量参考">配置参考</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="CinderDesk Web 控制台概览" width="100%" />
</picture>

</div>

---

## 概述

**CinderDesk** 将协议级兼容的 RustDesk ID 服务与中继服务器（`1.4.1+` / `1.5.x`）、原生 Rust HTTP/WebSocket API、企业级 RBAC/ACL 控制平面，以及静态内嵌的 React 19 Web 控制台与 WebCodecs 浏览器远程桌面融为一体，最终编译为**单个零运行时依赖的可执行文件**。

### 核心特性

- **单二进制、零运行时依赖**：将 Rust ID 服务（`:21115`/`:21116`）、内置 RFC 5389 STUN（`:21116/udp`）、零拷贝 TCP 中继（`:21117`）、HTTP/SSE/WS API（`:21114`）以及静态内嵌的 React 19 UI 打包为单个约 15 MB 的静态二进制文件——同时在 **Docker Hub**（`cinderdesk/cinderdesk`）与 **GHCR**（`ghcr.io/cinderdesk/cinderdesk`）发布多架构镜像（`linux/amd64`、`linux/arm64`），并在 GitHub Releases 提供预编译静态二进制文件。
- **内置浏览器远程桌面（WebClient）**：
  - 基于 **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**，无需安装任何插件，即可在 Chrome/Edge 120+、Firefox 130+ 和 Safari 17.4+ 中直接发起远程桌面连接。
  - **WebRTC DataChannel 点对点直连 + 无缝 `/ws/relay` 回退**：通过内置 STUN 服务与 DTLS 指纹固定，与 RustDesk `1.5.x` 受控端自动完成 P2P 打洞直连；针对 `1.4.x` 或对称型 NAT 自动回退至 `/ws/relay`；全程采用 KeyExchange v1（`SignedId` + X25519 + XSalsa20-Poly1305）端到端加密，并在工具栏实时展示 **传输方式徽标**（`WebRTC Direct` / `Relay`）以及 RTT/FPS/编码遥测信息。
  - **完整原生 IME / 中日韩输入法与加密密码保存**：浏览器原生 IME 组合输入（`compositionend` / Unicode `KeyEvent::chr`）可在 macOS、Windows 与 Linux 受控端上无缝使用；提供可选的按用户/按设备 **记住密码** 功能，静态存储采用 AES-256-GCM（`master.key`）加密。
  - 轻量无遮挡的悬浮 **选项** 与 **剪贴板** 弹层：支持滚轮方向反转（自然滚动）、滚轮滚动速度（`0.5×–2×`）、Ctrl/Cmd 键位互换、画质档位（`低`/`均衡`/`最佳`）、最大帧率（`自动`/`30`/`60`）、首选视频编码（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、多显示器切换、远程光标开关、断开时锁屏、禁用远程输入、隐私模式、刷新画面以及锁定远程屏幕。
- **10 种语言 Web 控制台与 WebClient（按需懒加载 i18n）**：
  - 原生支持 **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский 和 Português (Brasil)**，自动识别浏览器语言且不增加初始包体积负担。
- **企业级访问控制与身份认证**：
  - 支持三种准入模式（`open`、`authenticated_only`、`strict_acl`）、用户组、设备组、`ro`/`rw`/`full` 细粒度 ACL，以及个人/共享 RustDesk 地址簿。
  - 本地账号支持可配置的 Unicode 密码策略、**RFC 6238 TOTP 双因素认证（2FA）** 与一次性恢复码，并支持 **OIDC 单点登录（PKCE S256）** 及即时用户配置（JIT Provisioning）。
- **实时设备监控与精准审计日志**：
  - 提供实时 SSE 在线状态推送、活跃中继会话监控与一键强制断开，以及以会话为中心的连接/文件/安全审计日志，支持服务端校验的 WebClient WebRTC 与中继归因、活跃会话实时传输方式补全（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）、陈旧/僵尸会话自动封口及 CSV/JSON 导出。
- **双存储引擎与高可用故障转移**：
  - 单节点部署可直接采用内嵌 **SQLite**（WAL 模式，无需任何外部服务）；高可用场景支持 **PostgreSQL 16+** 及基于咨询锁（Advisory Lock）的主备自动故障转移。
- **强化密码学实现**：
  - 采用纯 Rust libsodium 兼容的 `ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（零 `RUSTSEC` 安全通告），并使用 AEAD `master.key` 密钥信封保护敏感凭证。

---

## 文档

| 指南 | 内容简介 |
|---|---|
| **[生产部署指南](../guides/deployment.md)** | Docker Compose（SQLite 与 PostgreSQL 16）、Linux 裸机 + `systemd`、源码编译、防火墙规则，以及 Caddy/Nginx HTTPS 反向代理配置。 |
| **[RustDesk 客户端配置指南](../guides/client-setup.md)** | 配置 Windows、macOS、Linux、iOS 和 Android 端 RustDesk 客户端、获取服务端公钥、登录账号及同步地址簿。 |
| **[浏览器 WebClient 指南](../guides/webclient.md)** | 浏览器兼容性、E2EE 与 WebRTC P2P + `/ws/relay` 回退架构、原生 IME 输入、加密密码保存，以及悬浮选项与剪贴板控制。 |
| **[访问控制、OIDC 单点登录与安全](../guides/sso-and-security.md)** | 准入模式、RBAC/ACL 规则、OIDC SSO 回调地址与 IdP 配置示例（Authentik、Keycloak、Entra ID、Google）、TOTP 2FA 及 CLI 应急恢复。 |
| **[运维、迁移与高可用指南](../guides/operations-and-ha.md)** | 完整 CLI 命令与环境变量参考、从 `hbbs` 迁移、备份与恢复、PostgreSQL 主备高可用部署以及 Prometheus 监控指标。 |
| **[故障排查与常见问题](../guides/troubleshooting.md)** | 诊断密钥不匹配、反向代理 Cookie/WebSocket 错误、中继与直连 P2P 行为分析，以及 `cinderdesk doctor` 诊断工具用法。 |

---

## 快速开始

按照以下分步指南，您可以在 5 分钟内将一台全新的 Linux 服务器配置为支持 HTTPS 的 CinderDesk 实例，并接入您的第一台 RustDesk 设备。

### 准备工作

1. **DNS 解析**：将一个域名（例如 `rd.example.com`）解析至服务器的公网 IPv4（以及可选的 IPv6）地址。
2. **防火墙规则**：在服务器防火墙或云服务商安全组中放行以下入站端口：
   - `80/tcp`、`443/tcp` — TLS 反向代理（Caddy 或 Nginx），用于 Web 控制台、客户端 API 与浏览器 WebClient（`HTTPS`/`WSS`）。
   - `21115/tcp` — RustDesk NAT 类型测试与在线状态位图。
   - `21116/tcp` **以及** `21116/udp` — RustDesk ID 服务（`hbbs`）与打洞协商。
   - `21117/tcp` — RustDesk 加密中继服务（`hbbr`）。
   - *（请保持 `21114/tcp` 仅监听 `127.0.0.1`，确保仅本机 TLS 反向代理可访问。）*

---

### 方式 A：Docker Compose 部署（推荐 — SQLite 单节点）

官方多架构（`linux/amd64` + `linux/arm64`）distroless 镜像已同步发布至 **Docker Hub**（`cinderdesk/cinderdesk:latest`）与 **GHCR**（`ghcr.io/cinderdesk/cinderdesk:latest`）。

#### 第 1 步：克隆仓库并创建 `.env` 配置文件

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# RustDesk 客户端用于 ID/中继连接（:21116/:21117）的公网域名或 IP
CINDER_PUBLIC_HOST=rd.example.com

# Web 控制台的公网 HTTPS 地址（OIDC SSO 回调与 WebClient Origin 校验必填）
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# 一次性初始管理员账号（仅在 users 表为空时生效一次）
# 密码至少 12 位且包含多种字符类型
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# 可选：改为从 GHCR 拉取镜像（默认从 Docker Hub 拉取）
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### 第 2 步：拉取镜像并启动 CinderDesk

```bash
# 从 Docker Hub 拉取官方多架构镜像（如需本地从源码编译，可追加 `--build`）
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **想使用 PostgreSQL 16 替代 SQLite？** 请在 `deploy/.env` 中添加 `POSTGRES_PASSWORD=<强数据库密码>`，并叠加 Postgres Compose 文件启动：
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **不想克隆仓库、想直接快速拉取？** 可运行 `docker pull cinderdesk/cinderdesk:latest`（独立 `docker run` 示例请参阅 [guides/deployment.md](../guides/deployment.md)）。

#### 第 3 步：验证服务就绪并获取服务端公钥

```bash
# 1. 确认 CinderDesk 已就绪（应返回 {"status":"ready"}）
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. 打印 RustDesk 服务端公钥（稍后需粘贴至 RustDesk 客户端）
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### 第 4 步：为 `21114` 端口配置 HTTPS（Caddy 自动 Let's Encrypt TLS）

生产环境登录和浏览器 WebClient 连接均要求使用 HTTPS/WSS。使用 [Caddy](https://caddyserver.com/) 仅需 5 行配置（完整示例见 [deploy/Caddyfile.example](../deploy/Caddyfile.example)，Nginx 配置见 [deploy/nginx.conf.example](../deploy/nginx.conf.example)）：

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

重载 Caddy 后，端到端验证 HTTPS 可用性：

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### 第 5 步：登录 Web 控制台

1. 在浏览器中打开 `https://rd.example.com`，使用 `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD` 登录。
2. 随时可点击右上角的地球图标菜单切换界面语言（支持 10 种语言）。
3. *（可选）* 首次登录后，建议从 `deploy/.env` 中移除 `CINDER_BOOTSTRAP_ADMIN_PASSWORD`。如需随时在 distroless 容器内手动创建用户（通过 `--password-stdin` 传入密码以避免终端回显），可执行：

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### 方式 B：单二进制 + `systemd`（Linux 裸机部署）

如果您希望不使用 Docker，直接在宿主机原生运行 CinderDesk：

#### 选项 B1 — 下载预编译发布版（最快）

从 [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest) 下载静态二进制压缩包（`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl` 或 `aarch64-apple-darwin`）及 `SHA256SUMS.txt`：

```bash
# Linux x86_64 示例（请将 v1.1.1 替换为最新发布标签）
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### 选项 B2 — 从源码编译

**前置依赖**：Rust 稳定版工具链、`protoc`（Protocol Buffers 编译器）、Node.js 22+ 以及 `pnpm`。

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. 构建内嵌的 React Web 控制台（编译 `cinder-api` 前必须执行）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 编译单个发布版二进制文件
cargo build --release --locked --bin cinderdesk

# 3. 安装二进制文件并创建服务用户与数据目录
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

创建环境配置文件 `/etc/cinderdesk/cinderdesk.env`：

```bash
sudo tee /etc/cinderdesk/cinderdesk.env >/dev/null <<'EOF'
CINDER_DATA_DIR=/var/lib/cinderdesk
CINDER_PUBLIC_HOST=rd.example.com
CINDER_PUBLIC_WEB_URL=https://rd.example.com
CINDER_API_BIND_IP=127.0.0.1
CINDER_API_PORT=21114
CINDER_TRUSTED_PROXIES=127.0.0.1,::1
EOF
sudo chmod 600 /etc/cinderdesk/cinderdesk.env
```

初始化密钥、创建首个管理员、运行自检并启动 `systemd` 服务：

```bash
# 生成服务端密钥对并打印公钥
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# 创建初始管理员账号（将以交互方式隐藏输入密码）
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# 启动前检查密钥、数据库与端口状态
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# 安装并启动 systemd 服务单元
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

随后按 [第 4 步](#第-4-步为-21114-端口配置-httpscaddy-自动-lets-encrypt-tls) 配置 Caddy 或 Nginx 反向代理（完整步骤请参阅 [guides/deployment.md](../guides/deployment.md)）。

---

### 本地快速体验（仅回环地址，无需 TLS 代理）

如需在本机快速试用（`127.0.0.1` / `localhost` 允许纯 HTTP 访问）：

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

随后在浏览器访问 `http://127.0.0.1:21114` 即可。

---

## 连接第一台 RustDesk 客户端

CinderDesk 启动后，打开 Web 控制台（`https://rd.example.com`）中的 **配置向导（Setup Guide）** 页面——页面会直接展示当前服务器的准确参数，并提供逐项一键复制按钮。

您也可以在 **RustDesk → 设置 → 网络 → ID/中继服务器** 中手动填写以下四项：

| RustDesk 客户端字段 | 填写值 |
|---|---|
| **ID 服务器** | `rd.example.com` *（默认端口 `21116`）* |
| **中继服务器** | `rd.example.com` *（默认端口 `21117`）* |
| **API 服务器** | `https://rd.example.com` |
| **Key** | `cinderdesk keygen --data-dir /data` 输出的公钥 *（或 `<data-dir>/id_ed25519.pub` 文件内容）* |

保存后，RustDesk 客户端底部状态栏将显示 **“就绪”**，设备也会立即出现在 Web 控制台的 **设备列表（Fleet）** 页面中。点击任意在线设备旁的 **网页连接（Connect (Web)）**，即可直接在浏览器内发起端到端加密的远程桌面会话。

关于移动端配置、客户端账号登录、地址簿同步与准入策略，请参阅 [guides/client-setup.md](../guides/client-setup.md)。

---

## 网络端口与防火墙

| 端口 | 协议 | 暴露范围 | 用途 |
|---|---|---|---|
| `21114` | TCP | 本机回环（`127.0.0.1`），置于 Caddy/Nginx 之后 | HTTP API、内置 Web 控制台、管理端 SSE（`/admin/api/events`）以及浏览器 WebClient WebSocket（`/ws/id`、`/ws/relay`）。 |
| `21115` | TCP | 公网 | RustDesk NAT 类型测试与在线状态位图。 |
| `21116` | TCP / UDP | 公网 | RustDesk ID 服务（`hbbs`）、设备注册、NAT 打洞、WebRTC ICE 协商中转及内置 RFC 5389 STUN（`:21116/udp`）。 |
| `21117` | TCP | 公网 | RustDesk 加密 TCP 中继（`hbbr`）。 |
| `9090` | TCP | 本机回环（`127.0.0.1`） | 可选的内部 Prometheus `/metrics` 监听端口（可通过 `CINDER_DISABLE_METRICS=true` 禁用）。 |

健康检查接口：`GET /healthz`（进程存活探针）与 `GET /readyz`（数据库及运行时就绪探针）。

---

## 工作区架构

| Crate / 目录 | 职责 |
|---|---|
| `crates/cinder-proto` | 打包引入的上游 RustDesk Protobuf 协议定义（`prost`）、帧编解码器，以及纯 Rust libsodium 兼容密码库（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共享配置、领域模型、内存级 `RuntimeHub` 在线状态/连接意图/会话状态机、AEAD 密钥信封（`master.key`）以及准入与认证原语。 |
| `crates/cinder-store` | 双引擎存储抽象层，支持内嵌 **SQLite**（WAL 模式）与 **PostgreSQL 16+**（内置咨询锁实现主备故障转移）。 |
| `crates/cinder-signal` | `:21115` NAT 测试与在线位图、`:21116` UDP/TCP 连接协商、单连接目标身份绑定，以及 WebRTC ICE 候选地址协调。 |
| `crates/cinder-relay` | `:21117` 零拷贝双向 TCP 中继，支持票据配额控制、优雅排空及会话流量/审计统计。 |
| `crates/cinder-api` | `:21114` RustDesk 客户端 API（`/api/*`）、管理端 REST + 合并推送 SSE API（`/admin/api/*`）、浏览器 WebClient WebSocket 桥接（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、可选内部 Prometheus `/metrics` 及 `rust-embed` SPA 托管。 |
| `crates/cinderdesk` | 单二进制 CLI 入口（`serve`、`doctor`、`keygen`、`migrate`、`user`、`import-hbbs`、`migrate-recovery-codes`）与分阶段优雅停机编排器。 |
| `web/` | React 19 + TypeScript + Vite SPA 控制台与按需懒加载 WebClient，在编译期静态嵌入 `cinder-api`。 |

---

## 国际化 (i18n)

CinderDesk 的 Web 控制台、登录流程与浏览器远程桌面客户端原生支持 **10 种语言**：

| 语言代码 | 语言 | README |
|---|---|---|
| `en` | English | [README.md](../README.md) |
| `zh-CN` | 简体中文 | [README.zh-CN.md](./README.zh-CN.md) |
| `zh-TW` | 繁體中文 | [README.zh-TW.md](./README.zh-TW.md) |
| `ja` | 日本語 | [README.ja.md](./README.ja.md) |
| `de` | Deutsch | [README.de.md](./README.de.md) |
| `fr` | Français | [README.fr.md](./README.fr.md) |
| `es` | Español | [README.es.md](./README.es.md) |
| `ko` | 한국어 | [README.ko.md](./README.ko.md) |
| `ru` | Русский | [README.ru.md](./README.ru.md) |
| `pt-BR` | Português (Brasil) | [README.pt-BR.md](./README.pt-BR.md) |

所有非英语 UI 语言包均经过动态代码分割并按需懒加载，严格将初始 JS 打包体积控制在 `< 150 KiB`（gzip 后）以内。

---

## 环境变量参考

| 变量 | 默认值 | 说明 |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | 存放 `id_ed25519`、`master.key` 及默认 SQLite 数据库的数据目录。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 文件路径 URL 或 PostgreSQL 连接串（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *（未设置）* | 对外通告的中继地址（`<host>:21117`）及客户端配置向导使用的公网域名/IP。 |
| `CINDER_PUBLIC_WEB_URL` | *（未设置）* | Web 控制台的公网 `https://` 基础 URL（**OIDC SSO 回调与 WebClient Origin 校验必填**）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 逗号分隔的允许中继 `host:port` 白名单列表。 |
| `CINDER_ALWAYS_USE_RELAY` | `false` | 强制所有 RustDesk 设备连接一律通过中继服务器转发。 |
| `CINDER_STUN_MODE` | `builtin` | 内置 `:21116/udp` RFC 5389 STUN 模式：`builtin`（默认，零第三方流量）、`disabled` 或 `custom`。 |
| `CINDER_ICE_SERVERS` | *（未设置）* | 逗号分隔的自定义 STUN/TURN URL（`CINDER_STUN_MODE=custom` 时必填；`builtin` 模式下可叠加自建 TURN）。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 逗号分隔的受信任反向代理 IP 或 CIDR 列表，用于安全解析最右侧不可信 `X-Forwarded-For` 与 `X-Forwarded-Proto`。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 原生服务端口（`21115`/`21116`/`21117`）的绑定地址。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）的绑定地址。 |
| `CINDER_MASTER_KEY` | *（自动生成文件）* | 十六进制或 Base64 编码的 32 字节主加密密钥，用于覆盖 `<data-dir>/master.key`。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 内部 Prometheus `/metrics` 监听地址与端口（`CINDER_DISABLE_METRICS=true` 可禁用；可配合 `CINDER_METRICS_TOKEN` 进行鉴权保护）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *（未设置）* | 一次性初始管理员凭据，仅在 `users` 表为空时生效。 |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *（未设置）* | 逗号分隔的内部 IdP 主机名列表，允许企业内网 OIDC SSO 解析至私网或回环 IP。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 仅供局域网/开发应急使用的开关，允许在纯 HTTP 下发非 `Secure` 管理端刷新 Cookie（切勿在公网开启）。 |

完整的 CLI 子命令列表、备份恢复流程、`hbbs` 数据迁移及 PostgreSQL 高可用故障转移方案，请参阅 [guides/operations-and-ha.md](../guides/operations-and-ha.md)。

---

## 开发与验证

```bash
# 前端类型检查、代码规范检查、单元/组件/国际化测试、生产构建及产物体积门禁
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust 代码格式化检查、严格 clippy 静态检查与全量测试套件（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 可选：运行真实 PostgreSQL 16 双引擎一致性、ACL、连接协商与高可用故障转移测试套件
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## 许可证

基于 [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) 协议开源。
