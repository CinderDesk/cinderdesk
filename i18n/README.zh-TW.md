<div align="center">

# 🔥 CinderDesk

**純 Rust 單一二進位檔 RustDesk 伺服器（`hbbs` + `hbbr`）、企業級控制平面，以及內建免外掛瀏覽器遠端桌面控制台。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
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

</div>

---

## 概覽

**CinderDesk** 結合了通訊協定完全相容的 RustDesk 信令與中繼伺服器（`1.4.1+ / 1.5.x`）、原生 Rust HTTP/WebSocket API、RBAC/ACL 控制平面，以及靜態內嵌的 React 19 SPA 控制台與 WebCodecs 瀏覽器遠端桌面——全部編譯為**單一零執行期相依的執行檔**。

### 核心亮點

- **單一二進位檔、零執行期相依**：將 Rust 信令服務（`:21115`/`:21116`）、零複製 TCP 中繼（`:21117`）、HTTP/SSE/WS API（`:21114`）以及靜態內嵌的 React 19 UI 整合在約 15 MB 的單一靜態執行檔中。
- **內建瀏覽器遠端桌面（WebClient）**：
  - 透過 **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**，無需安裝任何外掛即可在 Chrome/Edge 120+、Firefox 130+ 與 Safari 17.4+ 中直接操作遠端桌面。
  - 經由 `/ws/id` 與 `/ws/relay` 使用 RustDesk KeyExchange v0/v1 建立瀏覽器 ↔ 遠端主機之間的端對端加密（E2EE）工作階段。
  - 不干擾畫面的浮動 **選項** 與 **剪貼簿** 快顯面板：支援滑鼠滾輪反轉（自然捲動）、滾輪捲動速度（`0.5×–2×`）、Ctrl/Cmd 鍵位互換、畫質設定（`低`/`均衡`/`最佳`）、最大幀率（`自動`/`30`/`60`）、偏好的視訊編碼（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、遠端游標切換、斷線時鎖定、封鎖遠端輸入、隱私模式、強制重新整理畫面與鎖定遠端螢幕。
- **10 種語系 Web 控制台與 WebClient（按需延遲載入 i18n）**：
  - 原生支援 **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский 與 Português (Brasil)**，自動偵測瀏覽器語系且不造成初始套件肥大。
- **企業級存取控制與身分驗證**：
  - 提供三種准入模式（`open`、`authenticated_only`、`strict_acl`）、使用者群組、裝置群組、`ro`/`rw`/`full` ACL，以及個人/共用 RustDesk 通訊錄。
  - 支援本機帳號與可自訂 Unicode 密碼原則、**RFC 6238 TOTP 雙重驗證（2FA）** 及一次性備援碼，以及具備 JIT 自動佈建功能的 **OIDC 單一登入（PKCE S256）**。
- **即時裝置群組監控與整合稽核日誌**：
  - 即時 SSE 線上狀態串流、支援立即強制中斷連線的活躍中繼工作階段監控，以及以工作階段為核心的連線/檔案/安全稽核日誌，完整標示傳輸路徑（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）並支援匯出 CSV/JSON。
- **雙儲存引擎與高可用容錯移轉**：
  - 單節點部署可採用內嵌 **SQLite**（WAL 模式，無須額外外部服務）；高可用架構可選用 **PostgreSQL 16+**，透過工作階段層級諮詢主鎖實現主備自動容錯移轉。
- **強化型密碼學實作**：
  - 採用純 Rust 的 libsodium 相容實作：`ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（零 `RUSTSEC` 資安通報、零豁免項目），並搭配 AEAD `master.key` 金鑰信封加密機密資料。

---

## 工作區架構

| Crate / 目錄 | 職責 |
|---|---|
| `crates/cinder-proto` | 內建上游 RustDesk Protobuf 傳輸協定定義（`prost`）、訊框編解碼器，以及純 Rust libsodium 相容加密元件（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共用設定、領域模型、記憶體內 `RuntimeHub` 線上狀態/意圖/工作階段狀態機、AEAD 金鑰信封（`master.key`），以及准入與驗證基礎元件。 |
| `crates/cinder-store` | 雙引擎儲存抽象層，支援內嵌 **SQLite**（WAL 模式）與 **PostgreSQL 16+**（具備主備容錯移轉諮詢主鎖）。 |
| `crates/cinder-signal` | `:21115` NAT 類型測試與線上狀態位元圖、`:21116` UDP/TCP 信令服務、單一連線目標身分釘選，以及 WebRTC ICE 候選資訊中介。 |
| `crates/cinder-relay` | `:21117` 零複製雙向 TCP 中繼，具備票證配額控管、優雅排空與工作階段流量/稽核統計。 |
| `crates/cinder-api` | `:21114` RustDesk 用戶端 API（`/api/*`）、管理端 REST + 合併式 SSE API（`/admin/api/*`）、瀏覽器 WebClient WebSocket 橋接（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、選用內部 Prometheus `/metrics`，以及 `rust-embed` SPA 靜態資產分發。 |
| `crates/cinderdesk` | 單一二進位 CLI 進入點（`serve`、`doctor`、`user`、`import-hbbs`、`migrate-recovery-codes`）與分階段優雅關機編排器。 |
| `web/` | React 19 + TypeScript + Vite SPA 控制台與延遲載入 WebClient，於編譯時期靜態內嵌至 `cinder-api`。 |

---

## 快速開始

### 方式一：Docker Compose（SQLite，單節點）

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- 預設情況下，連接埠 `21114` 會繫結至 `127.0.0.1:21114`，以供前置 TLS 反向代理（Caddy/Nginx）轉發。
- `CINDER_BOOTSTRAP_ADMIN_*` 僅在 `users` 資料表為空時執行**一次**。若需隨時手動建立使用者，可執行：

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

### 方式三：從原始碼建置並執行

**事前準備**：Rust stable 工具鏈、`protoc`（Protocol Buffers 編譯器）、Node.js 22+ 與 `pnpm`。

```bash
# 1. 建置內嵌 Web 控制台靜態資產（編譯 `cinder-api` 前必須先執行）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 建置單一 Release 二進位檔
cargo build --release --bin cinderdesk

# 3. 執行啟動前診斷並啟動伺服器（預設使用 ./data 內的 SQLite）
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

若使用 systemd 部署，請參閱 [deploy/cinderdesk.service](../deploy/cinderdesk.service)。

---

## 網路連接埠與瀏覽器 WebClient（HTTPS / WSS）

| 連接埠 | 通訊協定 | 用途 |
|---|---|---|
| `21114` | TCP | HTTP API、內嵌 Web 控制台、管理端 SSE（`/admin/api/events`）及瀏覽器 WebClient WebSocket（`/ws/id`、`/ws/relay`）。請前置 TLS 反向代理並設定 `CINDER_TRUSTED_PROXIES`。 |
| `21115` | TCP | RustDesk NAT 類型測試與線上狀態位元圖。 |
| `21116` | TCP / UDP | RustDesk 會合信令（`hbbs`）、註冊、NAT 打洞與 WebRTC ICE 交換中介。 |
| `21117` | TCP | RustDesk 中繼服務（`hbbr`）。 |

健康檢查端點：`GET /healthz`（處理程序存活狀態）與 `GET /readyz`（儲存層就緒狀態）。

### 瀏覽器 WebClient 需求與反向代理

- **TLS 需求**：正式環境登入流程與 WebClient WebSocket 升級皆需使用 HTTPS/WSS（由符合 `CINDER_TRUSTED_PROXIES` 的代理傳遞 `X-Forwarded-Proto: https`，或本機測試時透過回環介面 `127.0.0.1`/`::1`）。
- **反向代理範本**：開箱即用的設定檔（包含 WebSocket Upgrade 標頭、停用緩衝的 SSE 串流及 1 小時閒置逾時）已提供於 [deploy/nginx.conf.example](../deploy/nginx.conf.example) 與 [deploy/Caddyfile.example](../deploy/Caddyfile.example)。
- **瀏覽器需求**：Chrome/Edge 120+、Safari 17.4+ 或 Firefox 130+，且須啟用 WebCodecs `VideoDecoder` 與 `OffscreenCanvas`。
- **傳輸說明**：瀏覽器 WebClient 工作階段會透過 `/ws/relay` 通道傳送端對端加密的 RustDesk 訊框，不受瀏覽器原生 Socket 限制，能在企業防火牆環境及所有 RustDesk `1.4.1+ / 1.5.x` 主機下穩定運作。

---

## 國際化 (i18n)

CinderDesk 的 Web 控制台、登入流程與瀏覽器遠端桌面用戶端原生支援 **10 種語系**：

| 代碼 | 語系 | README |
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

所有非英文 UI 語系包皆採用動態程式碼分割與按需延遲載入，嚴格維持 `< 150 KiB` gzipped 初始 JS 套件體積上限。

---

## 環境變數參考

| 變數 | 預設值 | 說明 |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | 存放 `id_ed25519`、`master.key` 與預設 SQLite 資料庫的資料目錄。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 檔案 URL 或 PostgreSQL 連線 URI（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *(未設定)* | 對外通告的公開主機名稱或 IP，用於中繼端點（`<host>:21117`）與用戶端設定指南。 |
| `CINDER_PUBLIC_WEB_URL` | *(未設定)* | Web 控制台的公開 `https://` 基礎 URL（**OIDC SSO 回呼**與 WebClient 來源檢查必填）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 以逗號分隔的允許中繼 `host:port` 端點清單。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 以逗號分隔的可信任反向代理 IP 或 CIDR，用於由右至左解析最右側不可信的 `X-Forwarded-For` 與 `X-Forwarded-Proto`。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 原生連接埠（`21115`/`21116`/`21117`）的繫結位址。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）的繫結位址。 |
| `CINDER_MASTER_KEY` | *(自動產生檔案)* | Hex/Base64 格式的 32 位元組主加密金鑰，用於覆寫 `<data-dir>/master.key`。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 內部 Prometheus `/metrics` 監聽位址與連接埠（設定 `CINDER_DISABLE_METRICS=true` 可停用；可搭配 `CINDER_METRICS_TOKEN` 進行權杖驗證）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(未設定)* | 一次性初始化管理員帳密，僅於 `users` 資料表為空時生效。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 僅限區網/開發環境使用的緊急逃生開關，允許透過純 HTTP 傳送非 `Secure` 的管理端重新整理 Cookie（切勿於公開網際網路啟用）。 |

---

## 維運、移轉與災難復原

### 匯入現有 `hbbs` SQLite 資料

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### 備份與還原（關鍵金鑰 + 資料庫）

請務必**同時**備份資料庫以及 `CINDER_DATA_DIR` 內的加密金鑰檔案：

1. **`id_ed25519` / `id_ed25519.pub`** —— 受 RustDesk 用戶端信任的伺服器身分金鑰對。
2. **`master.key`**（或 `CINDER_MASTER_KEY`）—— 用於加密已儲存通訊錄密碼與機密資料的 AEAD 信封主金鑰。
3. **資料庫**：
   - **SQLite**：使用 `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"` 進行線上備份。
   - **PostgreSQL**：使用 `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` 備份，並以 `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump` 還原。

開放流量前請先驗證完整性：

```bash
# SQLite 還原檢查
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL 還原檢查
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL 主備自動容錯移轉

在 PostgreSQL 模式下，CinderDesk 啟動時會取得工作階段層級的諮詢主鎖（`PG_LEADER_LOCK_KEY`）。若主節點失去鎖定工作階段，便會在有限的排空預算內進入故障關閉（fail-closed）停機流程，同時共用相同 `CINDER_DATABASE_URL`、`id_ed25519` 與 `master.key` 的備援節點會無縫接手。

### 從 `v0.5.0` 升級至 `v1.0.0` 與還原

1. **升級前先備份**：將資料庫與 `id_ed25519`、`master.key` 一併建立快照。
2. **PostgreSQL 高可用升級順序**：**優先**停止或將所有**備援**節點升級至 `v1.0.0`，**再**升級並啟動**主**節點，確保資料庫移轉 `0005`–`0006` 順利執行。
3. **選用離線 TOTP 備援碼移轉**：執行 `cinderdesk migrate-recovery-codes --data-dir /data`（或允許於下次兌換備援碼時自動延遲移轉）。
4. **支援的還原方式**：同時還原升級前的資料庫備份、`id_ed25519` 與 `master.key`。

---

## 開發與驗證

```bash
# 前端型別檢查、Lint、單元/元件/i18n 測試、正式環境建置與套件體積預算檢查
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust 程式碼格式檢查、嚴格 Clippy 檢查與完整測試套件（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 選用：執行真實 PostgreSQL 16 雙引擎一致性、ACL、信令與高可用容錯移轉測試套件
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## 授權條款

本專案採用 [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) 授權條款釋出。
