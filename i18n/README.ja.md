<div align="center">

# 🔥 CinderDesk

**純 Rust 製・単一バイナリの RustDesk サーバー（`hbbs` + `hbbr`）、エンタープライズ向けコントロールプレーン、およびプラグイン不要の埋め込みブラウザリモートデスクトップコンソール。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#概要)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#国際化-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <strong>日本語</strong> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

</div>

---

## 概要

**CinderDesk** は、ワイヤプロトコル互換の RustDesk シグナリング＆リレーサーバー（`1.4.1+ / 1.5.x`）、ネイティブ Rust HTTP/WebSocket API、RBAC/ACL コントロールプレーン、そして静的埋め込みの React 19 SPA コンソール＋WebCodecs ブラウザリモートデスクトップを統合し、**ランタイム依存ゼロの単一バイナリ**としてコンパイルした製品です。

### 主な特長

- **単一バイナリ・ランタイム依存ゼロ**：Rust 製シグナリング（`:21115`/`:21116`）、ゼロコピー TCP リレー（`:21117`）、HTTP/SSE/WS API（`:21114`）、静的埋め込みの React 19 UI を約 15 MB の単一静的バイナリに集約。
- **組み込みブラウザリモートデスクトップ（WebClient）**：
  - **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker** により、Chrome/Edge 120+、Firefox 130+、Safari 17.4+ でプラグイン不要のリモートデスクトップ操作を実現。
  - `/ws/id` および `/ws/relay` 上で RustDesk KeyExchange v0/v1 を用い、ブラウザ ↔ ホスト間のエンドツーエンド暗号化（E2EE）セッションを確立。
  - 作業を妨げないフローティング型の **オプション** ＆ **クリップボード** ポップオーバーを搭載：マウスホイール反転（ナチュラルスクロール）、ホイール速度（`0.5×–2×`）、Ctrl/Cmd キー入れ替え、画質（`低`/`バランス`/`最高`）、最大 FPS（`自動`/`30`/`60`）、優先ビデオコーデック（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、リモートカーソル表示切替、切断時ロック、リモート入力ブロック、プライバシーモード、画面リフレッシュ、リモート画面ロックに対応。
- **10 言語対応の Web コンソール＆WebClient（遅延ロード i18n）**：
  - **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский、Português (Brasil)** をネイティブサポート。ブラウザのロケールを自動検出し、初期バンドルサイズを肥大化させません。
- **エンタープライズ向けアクセス制御＆ID 管理**：
  - 3 つのアドミッションモード（`open`、`authenticated_only`、`strict_acl`）、ユーザーグループ、デバイスグループ、`ro`/`rw`/`full` ACL、個人用・共有 RustDesk アドレス帳を提供。
  - 設定可能な Unicode パスワードポリシー付きローカルアカウント、**RFC 6238 TOTP 2FA**＋ワンタイムリカバリーコード、JIT プロビジョニング対応の **OIDC シングルサインオン（PKCE S256）** をサポート。
- **リアルタイムフリート監視＆統合監査ログ**：
  - ライブ SSE プレゼンスストリーム、即時強制切断が可能なアクティブ・リレーセッション監視、さらにトランスポート経路（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）の帰属情報と CSV/JSON エクスポートを備えたセッション中心の接続・ファイル・セキュリティ監査ログ。
- **デュアルストレージエンジン＆HA フェイルオーバー**：
  - シングルノード構成には外部サービス不要の組み込み **SQLite**（WAL モード）、高可用性構成にはアドバイザリリーダーロックによるアクティブ・スタンバイ自動フェイルオーバーを備えた **PostgreSQL 16+** を選択可能。
- **堅牢な暗号実装**：
  - 純 Rust の libsodium 互換実装 `ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（`RUSTSEC` アドバイザリゼロ・例外免除ゼロ）と、AEAD `master.key` シークレットエンベロープを採用。

---

## ワークスペース構成

| Crate / ディレクトリ | 役割 |
|---|---|
| `crates/cinder-proto` | アップストリーム RustDesk の Protobuf ワイヤ定義（`prost`）、フレームコーデック、および純 Rust libsodium 互換暗号処理（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共通設定、ドメインモデル、インメモリ `RuntimeHub` のプレゼンス／インテント／セッション状態機械、AEAD シークレットエンベロープ（`master.key`）、アドミッション／認証プリミティブ。 |
| `crates/cinder-store` | 組み込み **SQLite**（WAL モード）と **PostgreSQL 16+**（アクティブ・スタンバイフェイルオーバー用アドバイザリリーダーロック付き）に対応するデュアルエンジンストレージ抽象層。 |
| `crates/cinder-signal` | `:21115` NAT タイプテスト＆オンラインビットマップ、`:21116` UDP/TCP シグナリング、接続単位のターゲット ID ピニング、WebRTC ICE 候補の仲介。 |
| `crates/cinder-relay` | `:21117` ゼロコピー双方向 TCP リレー。チケットクォータ制御、グレースフルドレイン、セッション通信量・監査アカウンティングを実装。 |
| `crates/cinder-api` | `:21114` RustDesk クライアント API（`/api/*`）、管理者 REST＋コアレス SSE API（`/admin/api/*`）、ブラウザ WebClient 用 WebSocket ブリッジ（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、任意の内部 Prometheus `/metrics`、および `rust-embed` による SPA 配信。 |
| `crates/cinderdesk` | 単一バイナリの CLI エントリーポイント（`serve`、`doctor`、`user`、`import-hbbs`、`migrate-recovery-codes`）と段階的グレースフルシャットダウンオーケストレーター。 |
| `web/` | ビルド時に `cinder-api` へ静的埋め込みされる React 19 + TypeScript + Vite 製 SPA コンソールおよび遅延ロード型 WebClient。 |

---

## クイックスタート

### 方法 1: Docker Compose（SQLite・シングルノード）

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- デフォルトでは、ポート `21114` は TLS リバースプロキシ（Caddy/Nginx）配下での運用を前提に `127.0.0.1:21114` にバインドされます。
- `CINDER_BOOTSTRAP_ADMIN_*` は `users` テーブルが空の場合に**一度だけ**適用されます。後から手動でユーザーを作成するには以下を実行します：

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### 方法 2: Docker Compose（PostgreSQL 16）

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### 方法 3: ソースからビルドして起動

**前提条件**：Rust stable ツールチェーン、`protoc`（Protocol Buffers コンパイラ）、Node.js 22+、`pnpm`。

```bash
# 1. 埋め込み Web コンソールのアセットをビルド（`cinder-api` のコンパイル前に必須）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 単一のリリースバイナリをビルド
cargo build --release --bin cinderdesk

# 3. 事前診断を実行し、サーバーを起動（デフォルトは ./data 内の SQLite）
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

systemd でのデプロイについては [deploy/cinderdesk.service](../deploy/cinderdesk.service) を参照してください。

---

## ネットワークポートとブラウザ WebClient（HTTPS / WSS）

| ポート | プロトコル | 用途 |
|---|---|---|
| `21114` | TCP | HTTP API、埋め込み Web コンソール、管理者 SSE（`/admin/api/events`）、およびブラウザ WebClient WebSocket（`/ws/id`、`/ws/relay`）。TLS リバースプロキシを前段に配置し、`CINDER_TRUSTED_PROXIES` を設定してください。 |
| `21115` | TCP | RustDesk NAT タイプテストおよびオンライン状態ビットマップ。 |
| `21116` | TCP / UDP | RustDesk ランデブーシグナリング（`hbbs`）、登録、ホールパンチング、WebRTC ICE 仲介。 |
| `21117` | TCP | RustDesk リレー（`hbbr`）。 |

ヘルスチェック：`GET /healthz`（プロセス生存確認）および `GET /readyz`（ストレージ準備完了確認）。

### ブラウザ WebClient の要件とリバースプロキシ

- **TLS 要件**：本番環境でのログインおよび WebClient の WebSocket アップグレードには HTTPS/WSS が必須です（`CINDER_TRUSTED_PROXIES` に一致するプロキシからの `X-Forwarded-Proto: https`、またはローカル評価時のループバック `127.0.0.1`/`::1`）。
- **リバースプロキシテンプレート**：WebSocket Upgrade ヘッダー、バッファリング無効の SSE ストリーミング、1 時間のアイドルタイムアウトを設定済みのテンプレートが [deploy/nginx.conf.example](../deploy/nginx.conf.example) および [deploy/Caddyfile.example](../deploy/Caddyfile.example) に同梱されています。
- **ブラウザ要件**：WebCodecs `VideoDecoder` と `OffscreenCanvas` が有効な Chrome/Edge 120+、Safari 17.4+、または Firefox 130+。
- **トランスポートに関する補足**：ブラウザ WebClient のセッションは、エンドツーエンド暗号化された RustDesk フレームを `/ws/relay` 経由でトンネリングするため、ブラウザ固有のソケット制限を受けず、企業ファイアウォール環境やあらゆる RustDesk `1.4.1+ / 1.5.x` ホストに対して安定して接続できます。

---

## 国際化 (i18n)

CinderDesk の Web コンソール、ログインフロー、ブラウザリモートデスクトップクライアントは **10 言語** をネイティブにサポートしています：

| コード | 言語 | README |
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

英語以外のすべての UI ロケールパックは動的にコード分割され、必要に応じて遅延ロードされるため、初回 JS バンドルサイズは厳格な `< 150 KiB`（gzip 圧縮後）の予算内に保たれます。

---

## 環境変数リファレンス

| 変数 | デフォルト | 説明 |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | `id_ed25519`、`master.key`、およびデフォルト SQLite データベースを格納するディレクトリ。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite ファイル URL または PostgreSQL 接続 URI（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *(未設定)* | リレーエンドポイント（`<host>:21117`）やクライアント設定ガイドで案内する公開ホスト名または IP。 |
| `CINDER_PUBLIC_WEB_URL` | *(未設定)* | Web コンソールの公開 `https://` ベース URL（**OIDC SSO コールバック**および WebClient のオリジン検証に必須）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 許可するリレーの `host:port` エンドポイントをカンマ区切りで指定。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 右端の非信頼ホップに基づく `X-Forwarded-For` と `X-Forwarded-Proto` の検証で信頼するリバースプロキシの IP または CIDR（カンマ区切り）。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk ネイティブポート（`21115`/`21116`/`21117`）のバインドアドレス。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）のバインドアドレス。 |
| `CINDER_MASTER_KEY` | *(自動生成ファイル)* | `<data-dir>/master.key` を上書きする 32 バイトのマスター暗号鍵（Hex または Base64 形式）。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 内部 Prometheus `/metrics` リスナー（無効化する場合は `CINDER_DISABLE_METRICS=true` を設定。`CINDER_METRICS_TOKEN` と併用可能）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(未設定)* | `users` テーブルが空の場合のみ適用される初回ブートストラップ用の管理者認証情報。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 平文 HTTP 上で `Secure` 属性のない管理者リフレッシュ Cookie を許可する LAN／開発専用の緊急回避設定（公開インターネット環境では絶対に有効化しないでください）。 |

---

## 運用・マイグレーション・ディザスタリカバリ

### 既存の `hbbs` SQLite データのインポート

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### バックアップとリストア（重要鍵＋データベース）

データベースと `CINDER_DATA_DIR` 内の暗号鍵データの**両方**を必ずバックアップしてください：

1. **`id_ed25519` / `id_ed25519.pub`** — RustDesk クライアントが信頼するサーバー識別鍵ペア。
2. **`master.key`**（または `CINDER_MASTER_KEY`）— 保存されたアドレス帳のパスワードやシークレットを暗号化する AEAD エンベロープ鍵。
3. **データベース**：
   - **SQLite**：`sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"` によるオンラインバックアップ。
   - **PostgreSQL**：`pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` でバックアップし、`pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump` でリストア。

トラフィックを受け入れる前に整合性を検証してください：

```bash
# SQLite リストア検証
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL リストア検証
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL アクティブ・スタンバイ自動フェイルオーバー

PostgreSQL モードでは、CinderDesk は起動時にセッションスコープのアドバイザリリーダーロック（`PG_LEADER_LOCK_KEY`）を取得します。プライマリがロックセッションを喪失すると、定められたドレイン時間内にフェイルクローズでシャットダウンし、同一の `CINDER_DATABASE_URL`、`id_ed25519`、`master.key` を共有するスタンバイノードがシームレスに引き継ぎます。

### `v0.5.0` から `v1.0.0` へのアップグレードとロールバック

1. **アップグレード前のバックアップ**：データベースとあわせて `id_ed25519` および `master.key` のスナップショットを取得します。
2. **PostgreSQL HA のアップグレード順序**：マイグレーション `0005`–`0006` を安全に実行するため、**先に**すべての**スタンバイ**ノードを停止または `v1.0.0` へアップグレードし、**その後**に**プライマリ**ノードをアップグレードして起動してください。
3. **任意のオフライン TOTP リカバリーコード移行**：`cinderdesk migrate-recovery-codes --data-dir /data` を実行します（または次回コード使用時の遅延移行に任せることも可能です）。
4. **サポート対象のロールバック**：アップグレード前のデータベースバックアップと `id_ed25519`・`master.key` をあわせてリストアします。

---

## 開発と検証

```bash
# フロントエンドの型チェック、Lint、ユニット／コンポーネント／i18n テスト、本番ビルド、バンドルサイズ予算チェック
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust のフォーマット確認、厳格な Clippy チェック、全テストスイート（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 任意：実環境の PostgreSQL 16 を用いたデュアルエンジン適合性・ACL・シグナリング・HA フェイルオーバーテスト
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## ライセンス

[GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) の下でライセンスされています。
