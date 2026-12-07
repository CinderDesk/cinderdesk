<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**純 Rust 製・単一バイナリの RustDesk サーバー（`hbbs` + `hbbr`）、エンタープライズ向けコントロールプレーン、およびプラグイン不要の埋め込みブラウザリモートデスクトップコンソール。**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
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

<p>
  <a href="#クイックスタート">クイックスタート</a> •
  <a href="#ドキュメント">ドキュメント</a> •
  <a href="#ネットワークポートとファイアウォール">ポートとファイアウォール</a> •
  <a href="#最初の-rustdesk-クライアントを接続する">クライアント設定</a> •
  <a href="#環境変数リファレンス">設定リファレンス</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="CinderDesk Web コンソール概要" width="100%" />
</picture>

</div>

---

## 概要

**CinderDesk** は、ワイヤプロトコル互換の RustDesk シグナリング＆リレーサーバー（`1.4.1+` / `1.5.x`）、ネイティブ Rust HTTP/WebSocket API、エンタープライズ向け RBAC/ACL コントロールプレーン、そして静的埋め込みの React 19 Web コンソール＋WebCodecs ブラウザリモートデスクトップを統合し、**ランタイム依存ゼロの単一バイナリ**としてコンパイルした製品です。

### 主な特長

- **単一バイナリ・ランタイム依存ゼロ**：Rust 製シグナリング（`:21115`/`:21116`）、内蔵 RFC 5389 STUN（`:21116/udp`）、ゼロコピー TCP リレー（`:21117`）、HTTP/SSE/WS API（`:21114`）、および静的埋め込みの React 19 UI を約 15 MB の単一静的バイナリに集約。マルチアーキテクチャ（`linux/amd64`、`linux/arm64`）イメージとして **Docker Hub**（`cinderdesk/cinderdesk`）および **GHCR**（`ghcr.io/cinderdesk/cinderdesk`）で公開されているほか、GitHub Releases ではビルド済み静的バイナリも配布しています。
- **組み込みブラウザリモートデスクトップ（WebClient）**：
  - **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker** により、Chrome/Edge 120+、Firefox 130+、Safari 17.4+ でプラグイン不要のリモートデスクトップ操作を実現。
  - **WebRTC DataChannel 直接 P2P ＋ シームレスな `/ws/relay` フォールバック**：内蔵 STUN サーバーと DTLS フィンガープリント固定を用いた RustDesk `1.5.x` ホストとの自動 P2P ホールパンチング、`1.4.x` や対称型 NAT 環境での `/ws/relay` への自動フォールバック、KeyExchange v1（`SignedId` + X25519 + XSalsa20-Poly1305）によるエンドツーエンド暗号化に対応し、ツールバーにリアルタイムの **トランスポートバッジ**（`WebRTC Direct` / `Relay`）と RTT/FPS/コーデックのテレメトリを表示。
  - **完全なネイティブ IME / CJK 入力と暗号化パスワード保存**：ブラウザのネイティブ IME 変換入力（`compositionend` / Unicode `KeyEvent::chr`）が macOS、Windows、Linux の各ターゲット上でシームレスに動作。ユーザー別・デバイス別の任意の **パスワードを記憶** 機能も備え、保存時は AES-256-GCM（`master.key`）で暗号化されます。
  - 作業を妨げないフローティング型の **オプション** ＆ **クリップボード** ポップオーバーを搭載：マウスホイール反転（ナチュラルスクロール）、ホイール速度（`0.5×–2×`）、Ctrl/Cmd キー入れ替え、画質（`低`/`バランス`/`最高`）、最大 FPS（`自動`/`30`/`60`）、優先ビデオコーデック（`VP9`/`H.264`/`AV1`/`VP8`/`H.265`）、マルチモニター切替、リモートカーソル表示切替、切断時ロック、リモート入力ブロック、プライバシーモード、画面リフレッシュ、リモート画面ロックに対応。
- **10 言語対応の Web コンソール＆WebClient（遅延ロード i18n）**：
  - **English、简体中文、繁體中文、日本語、Deutsch、Français、Español、한국어、Русский、Português (Brasil)** にネイティブ対応。ブラウザロケールを自動検出し、初期バンドルの肥大化を防ぎます。
- **エンタープライズ向けアクセス制御と ID 管理**：
  - 3 種類のアドミッションモード（`open`、`authenticated_only`、`strict_acl`）、ユーザーグループ、デバイスグループ、`ro`/`rw`/`full` 単位の ACL、個人/共有 RustDesk アドレス帳をサポート。
  - 設定可能な Unicode パスワードポリシーを備えたローカルアカウント、**RFC 6238 TOTP 2FA** と使い捨てリカバリコード、JIT プロビジョニング対応の **OIDC シングルサインオン（PKCE S256）** を内蔵。
- **リアルタイムフリート監視と正確な監査ログ**：
  - リアルタイム SSE プレゼンスストリーム、即時強制切断が可能なアクティブリレーセッション監視、さらにサーバー検証済みの WebClient WebRTC ＆ リレー帰属、リアルタイムなアクティブトランスポート種別補完（`Direct P2P`、`WebRTC Direct`、`UDP/TCP/LAN Direct`、`Relay`）、古い/ゾンビセッションの自動クローズ、および CSV/JSON エクスポートを備えたセッション中心の接続/ファイル/セキュリティ監査ログを提供。
- **デュアルストレージエンジンと HA フェイルオーバー**：
  - 単一ノード構成では外部サービス不要の組み込み **SQLite**（WAL モード）を利用可能。高可用性構成では **PostgreSQL 16+** によるアドバイザリリーダーロック方式のアクティブ・スタンバイ・フェイルオーバーに対応。
- **強化された暗号実装**：
  - 純 Rust の libsodium 互換 `ed25519-dalek 3.0` + `x25519-dalek 3.0`（`curve25519-dalek 5.x`）+ `XSalsa20Poly1305`（`RUSTSEC` 脆弱性ゼロ）および AEAD `master.key` シークレットエンベロープを採用。

---

## ドキュメント

| ガイド | 学べる内容 |
|---|---|
| **[本番デプロイガイド](../guides/deployment.md)** | Docker Compose（SQLite および PostgreSQL 16）、ベアメタル Linux + `systemd`、ソースビルド、ファイアウォール設定、Caddy/Nginx HTTPS リバースプロキシ構成。 |
| **[RustDesk クライアント設定ガイド](../guides/client-setup.md)** | Windows、macOS、Linux、iOS、Android の RustDesk クライアント設定、サーバー公開鍵の取得、サインイン、アドレス帳同期。 |
| **[ブラウザ WebClient ガイド](../guides/webclient.md)** | ブラウザ互換性、E2EE および WebRTC P2P + `/ws/relay` フォールバックアーキテクチャ、ネイティブ IME 入力、暗号化パスワード保存、フローティングオプション＆クリップボード操作。 |
| **[アクセス制御・OIDC SSO・セキュリティ](../guides/sso-and-security.md)** | アドミッションモード、RBAC/ACL ルール、OIDC SSO コールバック URL と IdP 設定例（Authentik、Keycloak、Entra ID、Google）、TOTP 2FA、CLI リカバリ手順。 |
| **[運用・移行・HA ガイド](../guides/operations-and-ha.md)** | CLI コマンド＆環境変数の完全リファレンス、`hbbs` からの移行、バックアップ/リストア、PostgreSQL アクティブ・スタンバイ HA、Prometheus メトリクス。 |
| **[トラブルシューティング & FAQ](../guides/troubleshooting.md)** | 鍵の不一致、リバースプロキシの Cookie/WebSocket エラー、リレー対ダイレクト P2P の挙動切り分け、`cinderdesk doctor` 診断の使い方。 |

---

## クイックスタート

このステップバイステップガイドに従えば、まっさらな Linux サーバーから HTTPS 対応の CinderDesk インスタンスを構築し、5 分以内に最初の RustDesk デバイスを接続できます。

### 事前準備

1. **DNS レコード**：ドメイン名（例：`rd.example.com`）をサーバーのパブリック IPv4（および任意の IPv6）アドレスに向けます。
2. **ファイアウォール設定**：サーバーまたはクラウドのセキュリティグループで以下のインバウンドポートを開放します：
   - `80/tcp`、`443/tcp` — Web コンソール、クライアント API、ブラウザ WebClient 向けの TLS リバースプロキシ（Caddy または Nginx、`HTTPS`/`WSS`）。
   - `21115/tcp` — RustDesk NAT テストおよびオンライン状態ビットマップ。
   - `21116/tcp` **および** `21116/udp` — RustDesk ランデブーシグナリング（`hbbs`）とホールパンチング。
   - `21117/tcp` — RustDesk 暗号化リレー（`hbbr`）。
   - *（`21114/tcp` は `127.0.0.1` にバインドしたままにし、ローカルの TLS リバースプロキシ経由でのみアクセスできるようにしてください。）*

---

### 方法 A: Docker Compose（推奨 — SQLite 単一ノード）

公式マルチアーキテクチャ（`linux/amd64` + `linux/arm64`）distroless イメージは **Docker Hub**（`cinderdesk/cinderdesk:latest`）および **GHCR**（`ghcr.io/cinderdesk/cinderdesk:latest`）の双方で公開されています。

#### ステップ 1: リポジトリをクローンし `.env` ファイルを作成する

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# RustDesk クライアントが ID/リレー（:21116/:21117）に使用する公開ドメインまたは IP
CINDER_PUBLIC_HOST=rd.example.com

# Web コンソールの公開 HTTPS URL（OIDC SSO および WebClient Origin 検証に必須）
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# 初回限りの初期管理者アカウント（users テーブルが空のときに 1 回だけ適用）
# 複数の文字種を含む 12 文字以上である必要があります
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# 任意：Docker Hub の代わりに GHCR からイメージを取得する場合
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### ステップ 2: CinderDesk を取得して起動する

```bash
# Docker Hub から公式マルチアーキテクチャイメージを取得（ソースからローカルビルドする場合は `--build` を付与）
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **SQLite の代わりに PostgreSQL 16 を使用する場合**：`deploy/.env` に `POSTGRES_PASSWORD=<強力なDBパスワード>` を追加し、Postgres 用 Compose ファイルを重ねて起動します。
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **クローンせずにワンライナーで試したい場合**：`docker pull cinderdesk/cinderdesk:latest` を実行してください（単体の `docker run` コマンド例は [guides/deployment.md](../guides/deployment.md) を参照）。

#### ステップ 3: ヘルスチェックとサーバー公開鍵の取得

```bash
# 1. CinderDesk が準備完了であることを確認（{"status":"ready"} が返る）
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. RustDesk サーバー公開鍵を表示（RustDesk クライアントに設定します）
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### ステップ 4: ポート `21114` を HTTPS で公開する（Caddy 自動 Let's Encrypt TLS）

本番環境でのログインおよびブラウザ WebClient 接続には HTTPS/WSS が必須です。[Caddy](https://caddyserver.com/) なら 5 行で設定できます（詳細は [deploy/Caddyfile.example](../deploy/Caddyfile.example)、Nginx の場合は [deploy/nginx.conf.example](../deploy/nginx.conf.example) を参照）：

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Caddy をリロードした後、HTTPS 経由の疎通をエンドツーエンドで確認します：

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### ステップ 5: Web コンソールにログインする

1. ブラウザで `https://rd.example.com` を開き、`CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD` でサインインします。
2. 右上の地球アイコンメニューからいつでも UI 言語を切り替えられます（10 言語対応）。
3. *（任意）* 初回ログイン後、`deploy/.env` から `CINDER_BOOTSTRAP_ADMIN_PASSWORD` を削除することを推奨します。distroless コンテナ内で手動でユーザーを作成する場合はいつでも以下を実行できます（TTY へのエコーを防ぐため `--password-stdin` でパスワードを渡します）：

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### 方法 B: 単一バイナリ + `systemd`（ベアメタル Linux）

Docker を使わず Linux ホスト上でネイティブ実行する場合の手順です。

#### オプション B1 — ビルド済みリリースバイナリをダウンロード（最速）

[GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest) から静的バイナリのアーカイブ（`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、または `aarch64-apple-darwin`）と `SHA256SUMS.txt` をダウンロードします：

```bash
# Linux x86_64 の例（v1.1.1 は最新のリリースタグに置き換えてください）
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### オプション B2 — ソースからビルドする

**前提条件**：Rust 安定版ツールチェーン、`protoc`（Protocol Buffers コンパイラ）、Node.js 22+、`pnpm`。

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. 埋め込み React Web コンソールをビルド（`cinder-api` コンパイル前に必須）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 単一リリースバイナリをコンパイル
cargo build --release --locked --bin cinderdesk

# 3. バイナリを配置し、サービスユーザーとデータディレクトリを作成
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

`/etc/cinderdesk/cinderdesk.env` を作成します：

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

鍵の初期化、最初の管理者作成、事前診断、および `systemd` 起動を実行します：

```bash
# サーバー鍵ペアを生成し公開鍵を表示
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# 初期管理者アカウントを作成（対話形式で非表示パスワード入力）
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# 起動前に鍵・データベース・ポートを検証
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# systemd ユニットを配置して起動
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

その後、[ステップ 4](#ステップ-4-ポート-21114-を-https-で公開するcaddy-自動-lets-encrypt-tls) の手順に従って Caddy または Nginx を構成してください（詳細は [guides/deployment.md](../guides/deployment.md) を参照）。

---

### ローカル評価（ループバック専用、TLS プロキシ不要）

手元のマシンで手軽に試用する場合（`127.0.0.1` / `localhost` では HTTP を許可）：

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

起動後、ブラウザで `http://127.0.0.1:21114` を開きます。

---

## 最初の RustDesk クライアントを接続する

CinderDesk が起動したら、Web コンソール（`https://rd.example.com`）の **セットアップガイド（Setup Guide）** ページを開いてください。各パラメーターにワンクリックコピーボタン付きで正確なサーバー設定値が表示されます。

または、**RustDesk → 設定 → ネットワーク → ID/中継サーバー** に以下の 4 項目を手動入力してください：

| RustDesk クライアント項目 | 設定値 |
|---|---|
| **ID サーバー** | `rd.example.com` *（デフォルトポート `21116`）* |
| **中継サーバー** | `rd.example.com` *（デフォルトポート `21117`）* |
| **API サーバー** | `https://rd.example.com` |
| **Key** | `cinderdesk keygen --data-dir /data` の出力値 *（または `<data-dir>/id_ed25519.pub`）* |

保存後、RustDesk クライアント下部に **「準備完了（Ready）」** と表示され、Web コンソールの **フリート（Fleet）** 画面に即座に表示されます。オンラインのデバイスで **接続 (Web)（Connect (Web)）** をクリックすると、ブラウザ上でそのままエンドツーエンド暗号化されたリモートデスクトップセッションを開始できます。

モバイルクライアント、クライアントサインイン、アドレス帳同期、アドミッションポリシーの詳細は [guides/client-setup.md](../guides/client-setup.md) を参照してください。

---

## ネットワークポートとファイアウォール

| ポート | プロトコル | 公開範囲 | 用途 |
|---|---|---|---|
| `21114` | TCP | ループバック（`127.0.0.1`）、Caddy/Nginx 配下 | HTTP API、埋め込み Web コンソール、管理用 SSE（`/admin/api/events`）、およびブラウザ WebClient 用 WebSocket（`/ws/id`、`/ws/relay`）。 |
| `21115` | TCP | 公開 | RustDesk NAT タイプ判定およびオンライン状態ビットマップ。 |
| `21116` | TCP / UDP | 公開 | RustDesk ランデブーシグナリング（`hbbs`）、ピア登録、ホールパンチング、WebRTC ICE 仲介、および内蔵 RFC 5389 STUN（`:21116/udp`）。 |
| `21117` | TCP | 公開 | RustDesk 暗号化 TCP リレー（`hbbr`）。 |
| `9090` | TCP | ループバック（`127.0.0.1`） | 任意の内部 Prometheus `/metrics` リスナー（`CINDER_DISABLE_METRICS=true` で無効化可能）。 |

ヘルスエンドポイント：`GET /healthz`（プロセス生存確認）および `GET /readyz`（データベース＆ランタイム準備完了確認）。

---

## ワークスペース構成

| Crate / ディレクトリ | 役割 |
|---|---|
| `crates/cinder-proto` | 取り込み済みのアップストリーム RustDesk Protobuf ワイヤ定義（`prost`）、フレームコーデック、および純 Rust 製 libsodium 互換暗号（`id_ed25519` / KeyExchange v0 & v1）。 |
| `crates/cinder-core` | 共通設定、ドメインモデル、インメモリ `RuntimeHub`（プレゼンス/インテント/セッション状態機械）、AEAD シークレットエンベロープ（`master.key`）、およびアドミッション/認証プリミティブ。 |
| `crates/cinder-store` | 組み込み **SQLite**（WAL モード）と **PostgreSQL 16+**（アドバイザリリーダーロックによるアクティブ・スタンバイ HA）に対応するデュアルストレージ抽象層。 |
| `crates/cinder-signal` | `:21115` NAT テスト＆オンラインビットマップ、`:21116` UDP/TCP シグナリング、接続単位のターゲット ID ピニング、および WebRTC ICE 候補仲介。 |
| `crates/cinder-relay` | `:21117` ゼロコピー双方向 TCP リレー（チケットクォータ、グレースフルドレイン、セッション通信量/監査計測）。 |
| `crates/cinder-api` | `:21114` RustDesk クライアント API（`/api/*`）、管理 REST + 集約 SSE API（`/admin/api/*`）、ブラウザ WebClient WebSocket ブリッジ（`/ws/id`、`/ws/relay`）、`/healthz`、`/readyz`、任意の内部 Prometheus `/metrics`、および `rust-embed` SPA 配信。 |
| `crates/cinderdesk` | 単一バイナリ CLI エントリポイント（`serve`、`doctor`、`keygen`、`migrate`、`user`、`import-hbbs`、`migrate-recovery-codes`）および段階的グレースフルシャットダウン制御。 |
| `web/` | コンパイル時に `cinder-api` へ静的埋め込みされる React 19 + TypeScript + Vite 製 SPA コンソールおよび遅延ロード WebClient。 |

---

## 国際化 (i18n)

CinderDesk の Web コンソール、ログインフロー、およびブラウザリモートデスクトップクライアントは **10 言語** にネイティブ対応しています：

| コード | 言語 | README |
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

英語以外のすべての UI ロケールパックは動的にコード分割されオンデマンドで遅延ロードされるため、初期 JS バンドルサイズは厳格な `< 150 KiB`（gzip 圧縮後）の予算内に維持されます。

---

## 環境変数リファレンス

| 変数 | デフォルト | 説明 |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | `id_ed25519`、`master.key`、デフォルト SQLite データベースを格納するディレクトリ。 |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite ファイル URL または PostgreSQL 接続 URI（`postgres://...`）。 |
| `CINDER_PUBLIC_HOST` | *（未設定）* | リレーエンドポイント（`<host>:21117`）の通知やクライアント設定ガイドに使用する公開ホスト名または IP。 |
| `CINDER_PUBLIC_WEB_URL` | *（未設定）* | Web コンソールの公開 `https://` ベース URL（**OIDC SSO コールバックおよび WebClient Origin 検証に必須**）。 |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 許可するリレー `host:port` エンドポイントのカンマ区切りリスト。 |
| `CINDER_ALWAYS_USE_RELAY` | `false` | すべての RustDesk ピア接続を強制的にリレーサーバー経由にします。 |
| `CINDER_STUN_MODE` | `builtin` | `:21116/udp` 内蔵 RFC 5389 STUN モード：`builtin`（既定・外部送信なし）、`disabled`、`custom`。 |
| `CINDER_ICE_SERVERS` | *（未設定）* | カンマ区切りのカスタム STUN/TURN URL（`CINDER_STUN_MODE=custom` 時に必須、`builtin` で TURN 追加可）。 |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 最右非信頼 `X-Forwarded-For` および `X-Forwarded-Proto` の解釈で信頼するリバースプロキシの IP または CIDR（カンマ区切り）。 |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk ネイティブポート（`21115`/`21116`/`21117`）のバインドアドレス。 |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API（`21114`）のバインドアドレス。 |
| `CINDER_MASTER_KEY` | *（自動生成ファイル）* | `<data-dir>/master.key` を上書きする 32 バイトのマスター暗号鍵（hex または base64）。 |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 内部 Prometheus `/metrics` リスナー（`CINDER_DISABLE_METRICS=true` で無効化、`CINDER_METRICS_TOKEN` で認証保護が可能）。 |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *（未設定）* | `users` テーブルが空のときに 1 回だけ適用される初期管理者資格情報。 |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *（未設定）* | 社内 OIDC SSO でプライベート/ループバック IP への名前解決を許可する内部 IdP ホスト名のカンマ区切りリスト。 |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | LAN/開発環境限定の緊急回避オプション。平文 HTTP 上で非 `Secure` の管理リフレッシュ Cookie を許可します（公開インターネットでは絶対に有効化しないでください）。 |

CLI サブコマンドの一覧、バックアップ/リストア手順、`hbbs` からの移行、および PostgreSQL HA フェイルオーバーの詳細は [guides/operations-and-ha.md](../guides/operations-and-ha.md) を参照してください。

---

## 開発と検証

```bash
# フロントエンドの型チェック、Lint、ユニット/コンポーネント/i18n テスト、本番ビルド、バンドルサイズ予算チェック
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust フォーマットチェック、厳格な clippy チェック、全テストスイート実行（SQLite）
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 任意：実 PostgreSQL 16 でのデュアルエンジン適合性、ACL、シグナリング、HA フェイルオーバーテストを実行
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## ライセンス

[GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) の下でライセンスされています。
