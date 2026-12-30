<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**純 Rust 單一二進位檔 RustDesk 伺服器（`hbbs` + `hbbr`）、企業級控制平面，以及內建免外掛瀏覽器遠端桌面控制台。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#概覽)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#國際化-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <strong>繁體中文</strong> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

<p>
  <a href="#快速開始">快速開始</a> •
  <a href="#文件">文件</a> •
  <a href="#網路連接埠與防火牆">連接埠與防火牆</a> •
  <a href="#連線第一台-rustdesk-用戶端">用戶端設定</a> •
  <a href="#環境變數參考">組態參考</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="CinderDesk Web 主控台總覽" width="100%" />
</picture>

</div>

---

## 概覽

**CinderDesk** 結合了通訊協定完全相容的 RustDesk ID 服務與中繼伺服器（`1.4.1+` / `1.5.x`）、原生 Rust HTTP/WebSocket API、企業級 RBAC/ACL 控制平面，以及靜態內嵌的 React 19 Web 控制台與 WebCodecs 瀏覽器遠端桌面——全部編譯為**單一零執行期相依的可執行檔**。

### 核心亮點

- **單一二進位檔、零執行期相依**：將 Rust ID 服務（`:21115`/`:21116`）、內建 RFC 5389 STUN（`:21116/udp`）、零複製 TCP 中繼（`:21117`）、HTTP/SSE/WS API（`:21114`）以及靜態內嵌的 React 19 UI 整合在約 15 MB 的單一靜態執行檔中——並於 **Docker Hub**（`cinderdesk/cinderdesk`）與 **GHCR**（`ghcr.io/cinderdesk/cinderdesk`）發佈多架構映像檔（`linux/amd64`、`linux/arm64`），同時在 GitHub Releases 提供預先編譯的靜態二進位檔。
- **內建瀏覽器遠端桌面（WebClient）**：
  - 透過 **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**，無需安裝任何外掛即可在 Chrome/Edge 120+、Firefox 130+ 與 Safari 17.4+ 中直接操作遠端桌面。
  - **WebRTC DataChannel P2P 直連 + 無縫 `/ws/relay` 備援**：透過內建 STUN 伺服器與 DTLS 指紋鎖定，與 RustDesk `1.5.x` 遠端主機自動完成 P2P 打洞直連；針對 `1.4.x` 或對稱式 NAT 自動退回 `/ws/relay`；全程以 KeyExchange v1（`SignedId` + X25519 + XSalsa20-Poly1305）端對端加密，並於工具列即時顯示 **傳輸路徑徽章**（`WebRTC Direct` / `Relay`）與 RTT/FPS/編碼遙測資訊。
  - **完整原生 IME / CJK 輸入與加密儲存密碼**：原生瀏覽器 IME 組字輸入（`compositionend` / Unicode `KeyEvent::chr`）可在 macOS、Windows 與 Linux 遠端主機上順暢運作；提供選用的個別使用者、個別裝置 **記住密碼** 功能，靜態儲存採用 AES-256-GCM（`master.key`）加密。
  - 不干擾畫面的浮動 **選項** 與 **剪貼簿** 快顯面板：支援滑鼠滾輪反轉（自然捲動）、滾輪捲動速度（`0.5×–2×`）、Ctrl/Cmd 鍵位互換、畫質設定（`低`/`均衡`/`最佳`）、最大幀率（`自動`/`30`/`60`）、偏好的視訊編碼（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、多螢幕切換、遠端游標切換、斷線時鎖定、封鎖遠端輸入、隱私模式、重新整理畫面與鎖定遠端螢幕。
- **10 種語系 Web 控制台與 WebClient（按需延遲載入 i18n）**：
  - 原生支援 **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский 與 Português (Brasil)**，自動偵測瀏覽器語系且不增加初始套件體積負擔。
- **企業級存取控制與身分驗證**：
  - 提供三種准入模式（`open`、`authenticated_only`、`strict_acl`）、使用者群組、裝置群組、`ro`/`rw`/`full` 細粒度 ACL，以及個人/共用 RustDesk 通訊錄。
  - 本機帳號支援可自訂的 Unicode 密碼原則、**RFC 6238 TOTP 雙重驗證（2FA）** 與單次使用救援碼，並支援 **OIDC 單一登入（PKCE S256）** 及即時帳號佈建（JIT Provisioning）。
- **即時裝置監控與精準稽核日誌**：
  - 內建即時 SSE 上線狀態串流、作用中中繼工作階段監控與即時強制斷線，以及以工作階段為核心的連線/檔案/安全稽核日誌，具備伺服器驗證的 WebClient WebRTC 與中繼歸因、作用中傳輸路徑即時補全（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）、陳舊/殭屍工作階段自動封存並支援 CSV/JSON 匯出。
- **雙儲存引擎與高可用容錯移轉**：
  - 單節點部署可直接使用內嵌 **SQLite**（WAL 模式，免額外外部服務）；高可用架構支援 **PostgreSQL 16+** 及透過諮詢鎖（Advisory Lock）實現的主備自動容錯移轉。
- **強化密碼學實作**：
  - 採用純 Rust libsodium 相容的 `ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（零 `RUSTSEC` 安全通報），並以 AEAD `master.key` 金鑰信封保護機敏資料。

---

## 文件

| 指南 | 內容簡介 |
|---|---|
| **[正式環境部署指南](../guides/deployment.md)** | Docker Compose（SQLite 與 PostgreSQL 16）、裸機 Linux + `systemd`、原始碼編譯、防火牆規則，以及 Caddy/Nginx HTTPS 反向代理設定。 |
| **[RustDesk 用戶端設定指南](../guides/client-setup.md)** | 設定 Windows、macOS、Linux、iOS 與 Android 版 RustDesk 用戶端、取得伺服器公鑰、登入帳號及同步通訊錄。 |
| **[瀏覽器 WebClient 指南](../guides/webclient.md)** | 瀏覽器相容性、E2EE 與 WebRTC P2P + `/ws/relay` 備援架構、原生 IME 輸入、加密儲存密碼，以及浮動選項與剪貼簿控制。 |
| **[存取控制、OIDC 單一登入與安全性](../guides/sso-and-security.md)** | 准入模式、RBAC/ACL 規則、OIDC SSO 回呼網址與 IdP 設定範例（Authentik、Keycloak、Entra ID、Google）、TOTP 2FA 及 CLI 緊急復原。 |
| **[維運、移轉與高可用指南](../guides/operations-and-ha.md)** | 完整 CLI 指令與環境變數參考、從 `hbbs` 移轉、備份與還原、PostgreSQL 主備高可用部署與 Prometheus 監控指標。 |
| **[疑難排解與常見問題](../guides/troubleshooting.md)** | 排查金鑰不符、反向代理 Cookie/WebSocket 錯誤、中繼與直連 P2P 行為差異，以及 `cinderdesk doctor` 診斷工具用法。 |

---

## 快速開始

依照以下逐步教學，您可以在 5 分鐘內將一台全新的 Linux 伺服器建置為具備 HTTPS 的 CinderDesk 執行個體，並完成第一台 RustDesk 裝置連線。

### 事前準備

1. **DNS 紀錄**：將網域名稱（例如 `rd.example.com`）指向伺服器的公開 IPv4（以及選用的 IPv6）位址。
2. **防火牆規則**：於伺服器防火牆或雲端安全群組開啟以下連入連接埠：
   - `80/tcp`、`443/tcp` — TLS 反向代理（Caddy 或 Nginx），提供 Web 控制台、用戶端 API 與瀏覽器 WebClient（`HTTPS`/`WSS`）。
   - `21115/tcp` — RustDesk NAT 類型測試與上線狀態位元圖。
   - `21116/tcp` **與** `21116/udp` — RustDesk ID 服務（`hbbs`）與 NAT 打洞協商。
   - `21117/tcp` — RustDesk 加密中繼服務（`hbbr`）。
   - *（請將 `21114/tcp` 維持繫結於 `127.0.0.1`，確保僅本機 TLS 反向代理能存取。）*

---

### 方法 A：Docker Compose 部署（建議 — SQLite 單節點）

官方多架構（`linux/amd64` + `linux/arm64`）distroless 映像檔已同步發佈於 **Docker Hub**（`cinderdesk/cinderdesk:latest`）與 **GHCR**（`ghcr.io/cinderdesk/cinderdesk:latest`）。

#### 步驟 1：複製儲存庫並建立 `.env` 設定檔

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# RustDesk 用戶端連線 ID/中繼伺服器（:21116/:21117）所用的公開網域或 IP
CINDER_PUBLIC_HOST=rd.example.com

# Web 控制台的公開 HTTPS 網址（OIDC SSO 回呼與 WebClient Origin 驗證必填）
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# 一次性初始管理員帳號（僅於 users 資料表為空時套用一次）
# 密碼至少需 12 個字元並混合多種字元類別
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# 選用：改由 GHCR 拉取映像檔（預設由 Docker Hub 拉取）
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### 步驟 2：拉取映像檔並啟動 CinderDesk

```bash
# 從 Docker Hub 拉取官方多架構映像檔（若要從原始碼在本機建置，可加上 `--build`）
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **想改用 PostgreSQL 16 而非 SQLite？** 請在 `deploy/.env` 加入 `POSTGRES_PASSWORD=<高強度資料庫密碼>`，並疊加 Postgres Compose 檔案啟動：
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **不想複製儲存庫、想直接一行指令拉取？** 執行 `docker pull cinderdesk/cinderdesk:latest`（獨立 `docker run` 範例請參閱 [guides/deployment.md](../guides/deployment.md)）。

#### 步驟 3：驗證服務就緒並取得伺服器公鑰

```bash
# 1. 確認 CinderDesk 已就緒（應回傳 {"status":"ready"}）
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. 印出 RustDesk 伺服器公鑰（稍後需貼上至 RustDesk 用戶端）
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### 步驟 4：為 `21114` 連接埠配置 HTTPS（Caddy 自動 Let's Encrypt TLS）

正式環境登入與瀏覽器 WebClient 連線皆需透過 HTTPS/WSS。使用 [Caddy](https://caddyserver.com/) 僅需 5 行設定（完整範例見 [deploy/Caddyfile.example](../deploy/Caddyfile.example)，Nginx 範例見 [deploy/nginx.conf.example](../deploy/nginx.conf.example)）：

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

重新載入 Caddy 後，驗證端對端 HTTPS 連線：

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### 步驟 5：登入 Web 控制台

1. 在瀏覽器開啟 `https://rd.example.com`，以 `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD` 登入。
2. 隨時可從右上角地球圖示選單切換介面語系（支援 10 種語言）。
3. *（選用）* 首次登入後，建議從 `deploy/.env` 移除 `CINDER_BOOTSTRAP_ADMIN_PASSWORD`。如需隨時在 distroless 容器內手動建立使用者（透過 `--password-stdin` 傳入密碼以避免 TTY 回顯），可執行：

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### 方法 B：單一二進位檔 + `systemd`（裸機 Linux）

若您偏好不使用 Docker、直接於主機原生執行 CinderDesk：

#### 選項 B1 — 下載預先編譯的發行版（最快）

前往 [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest) 下載靜態二進位檔壓縮包（`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl` 或 `aarch64-apple-darwin`）與 `SHA256SUMS.txt`：

```bash
# Linux x86_64 範例（請將 v1.1.1 替換為最新發行標籤）
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### 選項 B2 — 從原始碼編譯

**前置需求**：Rust 穩定版工具鏈、`protoc`（Protocol Buffers 編譯器）、Node.js 22+ 與 `pnpm`。

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. 建置內嵌的 React Web 控制台（編譯 `cinder-api` 前必須執行）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 編譯單一正式版二進位執行檔
cargo build --release --locked --bin cinderdesk

# 3. 安裝執行檔並建立服務帳號與資料目錄
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

建立環境設定檔 `/etc/cinderdesk/cinderdesk.env`：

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

初始化金鑰、建立第一位管理員、執行健康診斷並啟動 `systemd` 服務：

```bash
# 產生伺服器金鑰對並印出公鑰
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# 建立初始管理員帳號（將以互動方式隱藏輸入密碼）
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# 啟動前檢查金鑰、資料庫與連接埠狀態
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# 安裝並啟動 systemd 服務單元
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

接著請依 [步驟 4](#步驟-4為-21114-連接埠配置-httpscaddy-自動-lets-encrypt-tls) 設定 Caddy 或 Nginx 反向代理（完整說明請參閱 [guides/deployment.md](../guides/deployment.md)）。

---

### 本機評估試用（僅限迴路位址，免 TLS 代理）

若僅需在本機快速測試（`127.0.0.1` / `localhost` 允許純 HTTP 連線）：

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

隨後於瀏覽器開啟 `http://127.0.0.1:21114` 即可。

---

## 連線第一台 RustDesk 用戶端

CinderDesk 啟動後，開啟 Web 控制台（`https://rd.example.com`）的 **設定指南（Setup Guide）** 頁面——介面會顯示準確的伺服器參數並提供逐項一鍵複製按鈕。

您亦可在 **RustDesk → 設定 → 網路 → ID/中繼伺服器** 手動填入下列四個欄位：

| RustDesk 用戶端欄位 | 設定值 |
|---|---|
| **ID 伺服器** | `rd.example.com` *（預設連接埠 `21116`）* |
| **中繼伺服器** | `rd.example.com` *（預設連接埠 `21117`）* |
| **API 伺服器** | `https://rd.example.com` |
| **Key** | `cinderdesk keygen --data-dir /data` 的輸出內容 *（或 `<data-dir>/id_ed25519.pub`）* |

儲存後，RustDesk 用戶端底部將顯示 **「就緒」**，且該裝置會立即出現在 Web 控制台的 **裝置清單（Fleet）** 畫面中。點擊任一上線裝置上的 **網頁連線（Connect (Web)）**，即可直接在瀏覽器內開啟端對端加密的遠端桌面工作階段。

如需了解行動裝置用戶端、用戶端帳號登入、通訊錄同步與准入原則，請參閱 [guides/client-setup.md](../guides/client-setup.md)。

---

## 網路連接埠與防火牆

| 連接埠 | 通訊協定 | 開放範圍 | 用途 |
|---|---|---|---|
| `21114` | TCP | 本機迴路（`127.0.0.1`），位於 Caddy/Nginx 後方 | HTTP API、內嵌 Web 控制台、管理端 SSE（`/admin/api/events`）以及瀏覽器 WebClient WebSocket（`/ws/id`、`/ws/relay`）。 |
| `21115` | TCP | 公開 | RustDesk NAT 類型測試與上線狀態位元圖。 |
| `21116` | TCP / UDP | 公開 | RustDesk ID 服務（`hbbs`）、對等節點註冊、NAT 打洞、WebRTC ICE 仲介與內建 RFC 5389 STUN（`:21116/udp`）。 |
| `21117` | TCP | 公開 | RustDesk 加密 TCP 中繼（`hbbr`）。 |
| `9090` | TCP | 本機迴路（`127.0.0.1`） | 選用的內部 Prometheus `/metrics` 監聽埠（可設定 `CINDER_DISABLE_METRICS=true` 停用）。 |

健康檢查端點：`GET /healthz`（程序存活檢查）與 `GET /readyz`（資料庫與執行期就緒檢查）。

---

## 工作區架構

| Crate / 目錄 | 職責 |
|---|---|
| `crates/cinder-proto` | 內附的上游 RustDesk Protobuf 傳輸協定定義（`prost`）、訊框編解碼器，以及純 Rust libsodium 相容密碼庫（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共用組態、領域模型、記憶體內 `RuntimeHub` 上線狀態/連線意圖/工作階段狀態機、AEAD 密鑰信封（`master.key`）以及准入/認證原語。 |
| `crates/cinder-store` | 雙引擎儲存抽象層，支援內嵌 **SQLite**（WAL 模式）與 **PostgreSQL 16+**（搭配諮詢鎖實現主備容錯移轉）。 |
| `crates/cinder-signal` | `:21115` NAT 測試與上線位元圖、`:21116` UDP/TCP 連線協商、單連線目標身分鎖定，以及 WebRTC ICE 候選位址仲介。 |
| `crates/cinder-relay` | `:21117` 零複製雙向 TCP 中繼，提供票券配額、優雅排空與工作階段位元組/稽核計數。 |
| `crates/cinder-api` | `:21114` RustDesk 用戶端 API（`/api/*`）、管理端 REST + 合併推送 SSE API（`/admin/api/*`）、瀏覽器 WebClient WebSocket 橋接（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、選用內部 Prometheus `/metrics` 以及 `rust-embed` SPA 發佈。 |
| `crates/cinderdesk` | 單一二進位檔 CLI 進入點（`serve`、`doctor`、`keygen`、`migrate`、`user`、`import-hbbs`、`migrate-recovery-codes`）與分階段優雅關機協調器。 |
| `web/` | React 19 + TypeScript + Vite SPA 控制台與延遲載入 WebClient，於編譯時期靜態內嵌至 `cinder-api`。 |

---

## 國際化 (i18n)

CinderDesk 的 Web 控制台、登入流程與瀏覽器遠端桌面用戶端原生支援 **10 種語系**：

| 語系代碼 | 語言 | README |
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

所有非英語介面語系套件均經動態程式碼分割並按需延遲載入，嚴格將初始 JS 套件體積維持在 `< 150 KiB`（gzip 壓縮後）預算內。

---

## 環境變數參考

| 變數 | 預設值 | 說明 |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | 存放 `id_ed25519`、`master.key` 與預設 SQLite 資料庫的目錄。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 檔案 URL 或 PostgreSQL 連線字串（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *（未設定）* | 對外宣告的中繼端點（`<host>:21117`）及用戶端設定指南使用的公開主機名稱/IP。 |
| `CINDER_PUBLIC_WEB_URL` | *（未設定）* | Web 控制台的公開 `https://` 基礎網址（**OIDC SSO 回呼與 WebClient Origin 檢查必填**）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 以逗號分隔的允許中繼 `host:port` 端點清單。 |
| `CINDER_ALWAYS_USE_RELAY` | `false` | 強制所有 RustDesk 對等裝置連線一律經由中繼伺服器轉發。 |
| `CINDER_STUN_MODE` | `builtin` | 內建 `:21116/udp` RFC 5389 STUN 模式：`builtin`（預設，零第三方流量）、`disabled` 或 `custom`。 |
| `CINDER_ICE_SERVERS` | *（未設定）* | 逗號分隔的自訂 STUN/TURN URL（`CINDER_STUN_MODE=custom` 時必填；`builtin` 模式可附加自建 TURN）。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 以逗號分隔的受信任反向代理 IP 或 CIDR 清單，用於解析最右側非受信任的 `X-Forwarded-For` 與 `X-Forwarded-Proto`。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 原生連接埠（`21115`/`21116`/`21117`）的繫結位址。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）的繫結位址。 |
| `CINDER_MASTER_KEY` | *（自動產生檔案）* | 十六進位或 Base64 編碼的 32 位元組主加密金鑰，用於覆寫 `<data-dir>/master.key`。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 內部 Prometheus `/metrics` 監聽位址與連接埠（`CINDER_DISABLE_METRICS=true` 可停用；可選配 `CINDER_METRICS_TOKEN` 加強存取保護）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *（未設定）* | 一次性初始管理員憑證，僅在 `users` 資料表為空時生效。 |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *（未設定）* | 以逗號分隔的內部 IdP 主機名稱清單，允許企業內部 OIDC SSO 解析為私有或迴路 IP。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 僅供區網/開發緊急使用的例外開關，允許在純 HTTP 下傳送非 `Secure` 管理端重新整理 Cookie（切勿於公開網際網路啟用）。 |

完整的 CLI 子指令清單、備份還原程序、`hbbs` 資料移轉與 PostgreSQL 高可用容錯移轉方案，請參閱 [guides/operations-and-ha.md](../guides/operations-and-ha.md)。

---

## 開發與驗證

```bash
# 前端型別檢查、Lint 檢查、單元/元件/i18n 測試、正式環境建置與套件體積預算閘門
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust 格式檢查、嚴格 clippy 檢查與完整測試套件（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 選用：執行真實 PostgreSQL 16 雙引擎一致性、ACL、連線協商與高可用容錯移轉測試套件
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## 授權條款

採用 [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) 授權條款。
