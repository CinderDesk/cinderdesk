<div align="center">

# 🔥 CinderDesk

**纯 Rust 单二进制 RustDesk 服务器（`hbbs` + `hbbr`）、企业级控制平面与内置零插件浏览器远程桌面控制台。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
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

</div>

---

## 概述

**CinderDesk** 将协议级兼容的 RustDesk 信令与中继服务器（`1.4.1+ / 1.5.x`）、原生 Rust HTTP/WebSocket API、RBAC/ACL 控制平面，以及静态内嵌的 React 19 SPA 控制台和 WebCodecs 浏览器远程桌面融为一体，最终编译为**单个零运行时依赖的二进制文件**。

### 核心特性

- **单二进制、零运行时依赖**：将 Rust 信令服务（`:21115`/`:21116`）、零拷贝 TCP 中继（`:21117`）、HTTP/SSE/WS API（`:21114`）以及静态内嵌的 React 19 前端打包为单个约 15 MB 的静态可执行文件。
- **内置浏览器远程桌面（WebClient）**：
  - 基于 **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**，无需安装任何插件，即可在 Chrome/Edge 120+、Firefox 130+ 和 Safari 17.4+ 中直接发起远程桌面连接。
  - 通过 `/ws/id` 与 `/ws/relay` 使用 RustDesk KeyExchange v0/v1 实现浏览器 ↔ 受控端之间的端到端加密（E2EE）会话。
  - 轻量无遮挡的悬浮 **选项** 与 **剪贴板** 弹层：支持滚轮方向反转（自然滚动）、滚轮速度调节（`0.5×–2×`）、Ctrl/Cmd 键位互换、画质档位（`低`/`均衡`/`最佳`）、最大帧率（`自动`/`30`/`60`）、首选视频编码（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、远程光标开关、断开时自动锁屏、禁止远程输入、隐私模式、强制刷新画面以及锁定远程屏幕。
- **10 种语言 Web 控制台与 WebClient（按需懒加载 i18n）**：
  - 原生支持 **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский 与 Português (Brasil)**，自动识别浏览器语言且不会增加首屏包体积。
- **企业级访问控制与身份认证**：
  - 提供三种准入模式（`open`、`authenticated_only`、`strict_acl`），支持用户组、设备组、`ro`/`rw`/`full` 细粒度 ACL，以及个人/共享 RustDesk 地址簿。
  - 支持本地账号与可配置 Unicode 密码策略、**RFC 6238 TOTP 双因素认证（2FA）** 与一次性恢复码，以及支持 JIT 自动建号的 **OIDC 单点登录（PKCE S256）**。
- **实时设备状态与统一审计日志**：
  - 实时 SSE 在线状态流、支持一键强制踢出的活跃中继会话监控，以及以会话为中心的连接/文件/安全审计日志，清晰标注传输路径（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）并支持 CSV/JSON 导出。
- **双存储引擎与高可用故障转移**：
  - 单节点部署可使用内置 **SQLite**（WAL 模式，无需任何外部依赖），高可用场景可使用 **PostgreSQL 16+** 并通过会话级咨询主锁实现主备自动故障转移。
- **加固的密码学实现**：
  - 采用纯 Rust 的 libsodium 兼容实现：`ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（零 `RUSTSEC` 漏洞通告、零豁免），并配合 AEAD `master.key` 密钥信封保护敏感数据。

---

## 工作区架构

| Crate / 目录 | 职责 |
|---|---|
| `crates/cinder-proto` | 内置上游 RustDesk Protobuf 线缆协议定义（`prost`）、帧编解码器，以及纯 Rust libsodium 兼容加密模块（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共享配置、领域模型、内存 `RuntimeHub` 在线状态/意图/会话状态机、AEAD 密钥信封（`master.key`），以及准入与认证原语。 |
| `crates/cinder-store` | 双引擎存储抽象层，支持内置 **SQLite**（WAL 模式）和 **PostgreSQL 16+**（带主备故障转移咨询主锁）。 |
| `crates/cinder-signal` | `:21115` NAT 类型测试与在线位图、`:21116` UDP/TCP 信令服务、单连接目标身份绑定，以及 WebRTC ICE 候选协商中继。 |
| `crates/cinder-relay` | `:21117` 零拷贝双向 TCP 中继，支持票据配额控制、优雅排空以及会话流量与审计计量。 |
| `crates/cinder-api` | `:21114` RustDesk 客户端 API（`/api/*`）、管理端 REST + 合并式 SSE API（`/admin/api/*`）、浏览器 WebClient WebSocket 桥接（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、可选内部 Prometheus `/metrics`，以及 `rust-embed` SPA 静态资源分发。 |
| `crates/cinderdesk` | 单二进制 CLI 入口（`serve`、`doctor`、`user`、`import-hbbs`、`migrate-recovery-codes`）与分阶段优雅停机编排器。 |
| `web/` | React 19 + TypeScript + Vite SPA 控制台与按需懒加载 WebClient，在编译期静态内嵌进 `cinder-api`。 |

---

## 快速开始

### 方式一：Docker Compose（SQLite，单节点）

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- 默认情况下，端口 `21114` 仅绑定到 `127.0.0.1:21114`，便于前置 TLS 反向代理（Caddy/Nginx）。
- `CINDER_BOOTSTRAP_ADMIN_*` 仅在 `users` 表为空时执行**一次**。如需随时手动创建用户，可执行：

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### 方式二：Docker Compose（PostgreSQL 16）

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### 方式三：从源码构建并运行

**前置依赖**：Rust stable 工具链、`protoc`（Protocol Buffers 编译器）、Node.js 22+ 与 `pnpm`。

```bash
# 1. 构建内嵌 Web 控制台静态资源（编译 `cinder-api` 前必须完成）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 构建单个 Release 二进制文件
cargo build --release --bin cinderdesk

# 3. 执行启动前自检并启动服务（默认使用 ./data 下的 SQLite）
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

systemd 部署模板请参阅 [deploy/cinderdesk.service](../deploy/cinderdesk.service)。

---

## 网络端口与浏览器 WebClient（HTTPS / WSS）

| 端口 | 协议 | 用途 |
|---|---|---|
| `21114` | TCP | HTTP API、内置 Web 控制台、管理端 SSE（`/admin/api/events`）以及浏览器 WebClient WebSocket（`/ws/id`、`/ws/relay`）。请前置 TLS 反向代理并配置 `CINDER_TRUSTED_PROXIES`。 |
| `21115` | TCP | RustDesk NAT 类型探测与在线状态位图。 |
| `21116` | TCP / UDP | RustDesk 集合信令（`hbbs`）、设备注册、打洞协商与 WebRTC ICE 交换。 |
| `21117` | TCP | RustDesk 中继转发（`hbbr`）。 |

健康检查接口：`GET /healthz`（进程存活探针）与 `GET /readyz`（存储就绪探针）。

### 浏览器 WebClient 要求与反向代理

- **TLS 要求**：生产环境的登录流程与 WebClient WebSocket 升级必须通过 HTTPS/WSS 访问（由匹配 `CINDER_TRUSTED_PROXIES` 的代理传递 `X-Forwarded-Proto: https`，或本地评估时使用回环地址 `127.0.0.1`/`::1`）。
- **反向代理模板**：开箱即用的配置（包含 WebSocket Upgrade 请求头、无缓冲 SSE 流式传输及 1 小时空闲超时）已内置于 [deploy/nginx.conf.example](../deploy/nginx.conf.example) 与 [deploy/Caddyfile.example](../deploy/Caddyfile.example)。
- **浏览器要求**：Chrome/Edge 120+、Safari 17.4+ 或 Firefox 130+，且需启用 WebCodecs `VideoDecoder` 与 `OffscreenCanvas`。
- **传输说明**：浏览器 WebClient 会话通过 `/ws/relay` 隧道传输端到端加密的 RustDesk 数据帧，无需受限于浏览器原生套接字权限，可在企业防火墙环境与所有 RustDesk `1.4.1+ / 1.5.x` 受控端下稳定工作。

---

## 国际化 (i18n)

CinderDesk 的 Web 控制台、登录流程与浏览器远程桌面客户端原生支持 **10 种语言**：

| 代码 | 语言 | README |
|---|---|---|
| `en` | English | [README.md](../README.md) |
| `zh-CN` | 简体中文 | [i18n/README.zh-CN.md](./README.zh-CN.md) |
| `zh-TW` | 繁體中文 | [i18n/README.zh-TW.md](./README.zh-TW.md) |
| `ja` | 日本語 | [i18n/README.ja.md](./README.ja.md) |
| `de` | Deutsch | [i18n/README.de.md](./README.de.md) |
| `fr` | Français | [i18n/README.fr.md](./README.fr.md) |
| `es` | Español | [i18n/README.es.md](./README.es.md) |
| `ko` | 한국어 | [i18n/README.ko.md](./README.ko.md) |
| `ru` | Русский | [i18n/README.ru.md](./README.ru.md) |
| `pt-BR` | Português (Brasil) | [i18n/README.pt-BR.md](./README.pt-BR.md) |

所有非英文 UI 语言包均已动态代码拆分并按需懒加载，严格将首屏 gzipped JS 包体积控制在 `< 150 KiB` 预算之内。

---

## 环境变量参考

| 变量 | 默认值 | 说明 |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | 存放 `id_ed25519`、`master.key` 与默认 SQLite 数据库的数据目录。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 文件 URL 或 PostgreSQL 连接 URI（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *(未设置)* | 对外宣告的公网域名或 IP，用于中继地址（`<host>:21117`）与客户端接入向导。 |
| `CINDER_PUBLIC_WEB_URL` | *(未设置)* | Web 控制台的公网 `https://` 基础 URL（**OIDC SSO 回调**与 WebClient Origin 校验必填）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 逗号分隔的允许中继 `host:port` 端点白名单。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 逗号分隔的受信任反向代理 IP 或 CIDR，用于从右向左解析首个非信任 `X-Forwarded-For` 与 `X-Forwarded-Proto`。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 原生端口（`21115`/`21116`/`21117`）的监听地址。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）的监听地址。 |
| `CINDER_MASTER_KEY` | *(自动生成文件)* | Hex/Base64 编码的 32 字节主加密密钥，用于覆盖 `<data-dir>/master.key`。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 内部 Prometheus `/metrics` 监听地址与端口（设置 `CINDER_DISABLE_METRICS=true` 可关闭；可配合 `CINDER_METRICS_TOKEN` 鉴权）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(未设置)* | 一次性初始化管理员凭据，仅在 `users` 表为空时生效。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 仅限内网/开发环境的应急开关，允许在明文 HTTP 下发送非 `Secure` 的管理端刷新 Cookie（切勿在公网开启）。 |

---

## 运维、迁移与灾难恢复

### 导入已有 `hbbs` SQLite 数据

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### 备份与恢复（关键密钥 + 数据库）

请务必**同时**备份数据库以及 `CINDER_DATA_DIR` 中的密码学密钥材料：

1. **`id_ed25519` / `id_ed25519.pub`** —— RustDesk 客户端信任的服务器身份密钥对。
2. **`master.key`**（或 `CINDER_MASTER_KEY`）—— 用于加密存储地址簿密码与其他机密的 AEAD 信封主密钥。
3. **数据库**：
   - **SQLite**：通过 `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"` 进行在线热备。
   - **PostgreSQL**：使用 `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` 备份，并通过 `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump` 恢复。

放开业务流量前请先校验完整性：

```bash
# SQLite 恢复检查
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL 恢复检查
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL 主备自动故障转移

在 PostgreSQL 模式下，CinderDesk 启动时会获取会话级咨询主锁（`PG_LEADER_LOCK_KEY`）。如果主节点失去锁会话，它会在限定的排空预算时间内执行故障关闭（fail-closed）退出，同时共享同一 `CINDER_DATABASE_URL`、`id_ed25519` 与 `master.key` 的备节点将无缝接管服务。

### 从 `v0.5.0` 升级至 `v1.0.0` 与回滚

1. **升级前先备份**：同步备份数据库、`id_ed25519` 与 `master.key`。
2. **PostgreSQL 高可用升级顺序**：**先**停止或将所有**备节点**升级至 `v1.0.0`，**再**升级并启动**主节点**，确保数据库迁移 `0005`–`0006` 顺利完成。
3. **可选的离线 TOTP 恢复码迁移**：运行 `cinderdesk migrate-recovery-codes --data-dir /data`（或允许在下次使用恢复码时自动懒迁移）。
4. **受支持的回滚方式**：同时还原升级前的数据库备份、`id_ed25519` 与 `master.key`。

---

## 开发与验证

```bash
# 前端类型检查、代码检查、单元/组件/i18n 测试、生产构建及包体积预算门禁
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust 代码格式检查、严格 Clippy 检查及全量测试套件（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 可选：运行真实 PostgreSQL 16 双引擎一致性、ACL、信令与高可用故障转移测试套件
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## 许可证

本项目基于 [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) 开源许可发布。
