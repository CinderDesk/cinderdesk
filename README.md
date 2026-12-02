<div align="center">

# 🔥 CinderDesk

**A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), enterprise control plane, and embedded zero-plugin Browser Remote Desktop console.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](./LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#overview)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#internationalization-i18n)

<p>
  <strong>English</strong> ·
  <a href="./i18n/README.zh-CN.md">简体中文</a> ·
  <a href="./i18n/README.zh-TW.md">繁體中文</a> ·
  <a href="./i18n/README.ja.md">日本語</a> ·
  <a href="./i18n/README.de.md">Deutsch</a> ·
  <a href="./i18n/README.fr.md">Français</a> ·
  <a href="./i18n/README.es.md">Español</a> ·
  <a href="./i18n/README.ko.md">한국어</a> ·
  <a href="./i18n/README.ru.md">Русский</a> ·
  <a href="./i18n/README.pt-BR.md">Português (Brasil)</a>
</p>

</div>

---

## Overview

**CinderDesk** combines a wire-compatible RustDesk signaling & relay server (`1.4.1+ / 1.5.x`) with a native Rust HTTP/WebSocket API, RBAC/ACL control plane, and a statically embedded React 19 SPA console + WebCodecs Browser Remote Desktop—compiled into **one zero-runtime-dependency binary**.

### Key Highlights

- **Single Binary, Zero Runtime Dependencies**: Rust signaling (`:21115`/`:21116`), zero-copy TCP relay (`:21117`), HTTP/SSE/WS API (`:21114`), and statically embedded React 19 UI in a single ~15 MB static binary.
- **Built-in Browser Remote Desktop (WebClient)**:
  - Zero-plugin remote desktop directly inside Chrome/Edge 120+, Firefox 130+, and Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - End-to-end encrypted (E2EE) browser ↔ host sessions over `/ws/id` & `/ws/relay` using RustDesk KeyExchange v0/v1.
  - Floating non-intrusive **Options** & **Clipboard** popovers: mouse wheel invert (natural scroll), wheel scroll speed (`0.5×–2×`), Ctrl/Cmd swap, image quality (`Low`/`Balanced`/`Best`), max FPS (`Auto`/`30`/`60`), preferred video codec (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), remote cursor toggle, lock on disconnect, block remote input, privacy mode, screen refresh, and lock remote screen.
- **10-Language Web Console & WebClient (Lazy-Loaded i18n)**:
  - Native support for **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский, and Português (Brasil)** with automatic browser locale detection and zero initial-bundle bloat.
- **Enterprise Access Control & Identity**:
  - Three admission modes (`open`, `authenticated_only`, `strict_acl`), user groups, device groups, `ro`/`rw`/`full` ACLs, and personal/shared RustDesk address books.
  - Local accounts with configurable Unicode password policies, **RFC 6238 TOTP 2FA** + single-use recovery codes, and **OIDC Single Sign-On (PKCE S256)** with JIT provisioning.
- **Real-Time Fleet & Unified Audit Logs**:
  - Live SSE presence stream, active relay session monitor with instant kick, and session-centric connection/file/security audit logs with transport attribution (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) and CSV/JSON export.
- **Dual Storage Engine & HA Failover**:
  - Embedded **SQLite** (WAL mode, zero external services) for single-node deployments, or **PostgreSQL 16+** with advisory leader-lock active-standby failover for high availability.
- **Hardened Cryptography**:
  - Pure-Rust libsodium-compatible `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zero `RUSTSEC` advisories, zero waivers) and AEAD `master.key` secret envelope.

---

## Workspace Architecture

| Crate / Directory | Responsibility |
|---|---|
| `crates/cinder-proto` | Vendored upstream RustDesk protobuf wire definitions (`prost`), framed codecs, and pure-Rust libsodium-compatible crypto (`id_ed25519` / KeyExchange v0 & v1). |
| `crates/cinder-core` | Shared configuration, domain models, in-memory `RuntimeHub` presence/intent/session state machine, AEAD secret envelope (`master.key`), and admission/auth primitives. |
| `crates/cinder-store` | Dual-engine storage abstraction supporting embedded **SQLite** (WAL mode) and **PostgreSQL 16+** (with advisory leader lock for active-standby failover). |
| `crates/cinder-signal` | `:21115` NAT test & online bitmap, `:21116` UDP/TCP signaling, per-connection target-identity pinning, and WebRTC ICE candidate mediation. |
| `crates/cinder-relay` | `:21117` zero-copy bidirectional TCP relay with ticket quotas, graceful drain, and session byte/audit accounting. |
| `crates/cinder-api` | `:21114` RustDesk client API (`/api/*`), Admin REST + coalesced SSE API (`/admin/api/*`), Browser WebClient WebSocket bridges (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, optional internal Prometheus `/metrics`, and `rust-embed` SPA delivery. |
| `crates/cinderdesk` | Single-binary CLI entrypoint (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) and phased graceful shutdown orchestrator. |
| `web/` | React 19 + TypeScript + Vite SPA console & lazy-loaded WebClient statically embedded into `cinder-api` at compile time. |

---

## Quick Start

### Option 1: Docker Compose (SQLite, single node)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- By default, port `21114` binds to `127.0.0.1:21114` for fronting with a TLS reverse proxy (Caddy/Nginx).
- `CINDER_BOOTSTRAP_ADMIN_*` runs **once** on an empty `users` table. To create users manually at any time:

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Option 2: Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### Option 3: Build & Run from Source

**Prerequisites**: Rust stable toolchain, `protoc` (Protocol Buffers compiler), Node.js 22+, and `pnpm`.

```bash
# 1. Build embedded web console assets (required before compiling `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Build the single release binary
cargo build --release --bin cinderdesk

# 3. Run pre-flight diagnostics and start the server (default SQLite in ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

For systemd deployments, see [deploy/cinderdesk.service](./deploy/cinderdesk.service).

---

## Network Ports & Browser WebClient (HTTPS / WSS)

| Port | Protocol | Purpose |
|---|---|---|
| `21114` | TCP | HTTP API, embedded Web Console, Admin SSE (`/admin/api/events`), and Browser WebClient WebSockets (`/ws/id`, `/ws/relay`). Front with a TLS reverse proxy and configure `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | RustDesk NAT type test & online status bitmap. |
| `21116` | TCP / UDP | RustDesk rendezvous signaling (`hbbs`), registration, punch-hole, and WebRTC ICE mediation. |
| `21117` | TCP | RustDesk relay (`hbbr`). |

Health checks: `GET /healthz` (process liveness) and `GET /readyz` (storage readiness).

### Browser WebClient Requirements & Reverse Proxy

- **TLS Requirement**: Production logins and WebClient WebSocket upgrades require HTTPS/WSS (`X-Forwarded-Proto: https` from a peer matching `CINDER_TRUSTED_PROXIES`, or loopback `127.0.0.1`/`::1` for local evaluation).
- **Reverse Proxy Templates**: Ready-to-use configs with WebSocket Upgrade headers, unbuffered SSE streaming, and 1-hour idle timeouts are included in [deploy/nginx.conf.example](./deploy/nginx.conf.example) and [deploy/Caddyfile.example](./deploy/Caddyfile.example).
- **Browser Requirements**: Chrome/Edge 120+, Safari 17.4+, or Firefox 130+ with WebCodecs `VideoDecoder` and `OffscreenCanvas` enabled.
- **Transport Note**: Browser WebClient sessions tunnel end-to-end encrypted RustDesk frames over `/ws/relay` so they work reliably across corporate firewalls and all RustDesk `1.4.1+ / 1.5.x` hosts without native browser socket restrictions.

---

## Internationalization (i18n)

CinderDesk's Web Console, Login flow, and Browser Remote Desktop Client natively support **10 languages**:

| Code | Language | README |
|---|---|---|
| `en` | English | [README.md](./README.md) |
| `zh-CN` | 简体中文 | [i18n/README.zh-CN.md](./i18n/README.zh-CN.md) |
| `zh-TW` | 繁體中文 | [i18n/README.zh-TW.md](./i18n/README.zh-TW.md) |
| `ja` | 日本語 | [i18n/README.ja.md](./i18n/README.ja.md) |
| `de` | Deutsch | [i18n/README.de.md](./i18n/README.de.md) |
| `fr` | Français | [i18n/README.fr.md](./i18n/README.fr.md) |
| `es` | Español | [i18n/README.es.md](./i18n/README.es.md) |
| `ko` | 한국어 | [i18n/README.ko.md](./i18n/README.ko.md) |
| `ru` | Русский | [i18n/README.ru.md](./i18n/README.ru.md) |
| `pt-BR` | Português (Brasil) | [i18n/README.pt-BR.md](./i18n/README.pt-BR.md) |

All non-English UI locale packs are dynamically code-split and lazy-loaded on demand, preserving a strict `< 150 KiB` gzipped initial JS bundle budget.

---

## Environment Variables Reference

| Variable | Default | Description |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | Directory holding `id_ed25519`, `master.key`, and default SQLite database. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite file URL or PostgreSQL connection URI (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(unset)* | Public hostname/IP advertised for relay endpoints (`<host>:21117`) and client setup guide. |
| `CINDER_PUBLIC_WEB_URL` | *(unset)* | Public `https://` base URL of the Web Console (**required for OIDC SSO callbacks** and WebClient origin checks). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Comma-separated allowlisted relay `host:port` endpoints. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated reverse-proxy IPs or CIDRs trusted for rightmost-untrusted `X-Forwarded-For` and `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind address for RustDesk native ports (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind address for HTTP/WS API (`21114`). |
| `CINDER_MASTER_KEY` | *(auto-generated file)* | Hex/base64 32-byte master encryption key overriding `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Internal Prometheus `/metrics` listener (set `CINDER_DISABLE_METRICS=true` to disable; pair with `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(unset)* | One-time bootstrap admin credentials applied only on an empty `users` table. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Emergency LAN/dev-only escape hatch allowing non-`Secure` admin refresh cookies over plain HTTP (never enable on public internet). |

---

## Operations, Migration & Disaster Recovery

### Importing Existing `hbbs` SQLite Data

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Backup & Restore (Critical Keys + Database)

Always back up **both** the database **and** the cryptographic material inside `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** — server identity keypair trusted by RustDesk clients.
2. **`master.key`** (or `CINDER_MASTER_KEY`) — AEAD envelope key encrypting stored address-book passwords and secrets.
3. **Database**:
   - **SQLite**: online backup via `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` and restore via `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Verify integrity before opening traffic:

```bash
# SQLite restore check
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL restore check
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL Active-Standby Failover

In PostgreSQL mode, CinderDesk acquires a session-scoped advisory leader lock (`PG_LEADER_LOCK_KEY`) on startup. If the primary loses its lock session, it enters fail-closed shutdown within a bounded drain budget while a standby sharing `CINDER_DATABASE_URL`, `id_ed25519`, and `master.key` seamlessly takes over.

### Upgrading from `v0.5.0` to `v1.0.0` & Rollback

1. **Back up before upgrading**: snapshot the database together with `id_ed25519` and `master.key`.
2. **PostgreSQL HA upgrade order**: stop or upgrade all **standby** nodes to `v1.0.0` **first**, then upgrade and start the **primary** node so migrations `0005`–`0006` execute cleanly.
3. **Optional offline TOTP recovery-code migration**: run `cinderdesk migrate-recovery-codes --data-dir /data` (or allow lazy migration on next redemption).
4. **Supported rollback**: restore the pre-upgrade database backup together with `id_ed25519` and `master.key`.

---

## Development & Verification

```bash
# Frontend typecheck, lint, unit/component/i18n tests, production build, and bundle budget gate
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust formatting, strict clippy, and full test suite (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Optional: include real PostgreSQL 16 dual-engine conformance, ACL, signaling & HA failover suites
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](./LICENSE).
