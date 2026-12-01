# CinderDesk

> A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), control plane, and embedded modern SPA console.

## Overview

**CinderDesk** combines a wire-compatible RustDesk signaling/relay engine (`1.4.1+ / 1.5.x`) with a native Rust HTTP API and a statically embedded React 19 web console—compiled into **one zero-runtime-dependency binary**.

### Workspace Architecture

| Crate / Directory | Responsibility |
|---|---|
| `crates/cinder-proto` | Vendored upstream RustDesk protobuf wire definitions (`prost`), framed codecs, and pure-Rust libsodium-compatible crypto (`id_ed25519` / KeyExchange v0 & v1). |
| `crates/cinder-core` | Shared configuration, domain models, in-memory `RuntimeHub` presence/intent/session state machine, AEAD secret envelope (`master.key`), and admission/auth primitives. |
| `crates/cinder-store` | Dual-engine storage abstraction supporting embedded **SQLite** (WAL mode, zero external dependencies) and **PostgreSQL 16+** (with advisory leader lock for active-standby failover). |
| `crates/cinder-signal` | `:21115` NAT test & online bitmap, `:21116` UDP/TCP signaling, per-connection target-identity pinning, and WebRTC ICE candidate mediation. |
| `crates/cinder-relay` | `:21117` zero-copy bidirectional TCP relay with ticket quotas, graceful drain, and session byte/audit accounting. |
| `crates/cinder-api` | `:21114` RustDesk client API (`/api/*`), Admin REST + coalesced SSE API (`/admin/api/*`), `/healthz`, `/readyz`, optional internal Prometheus metrics, and `rust-embed` SPA delivery. |
| `crates/cinderdesk` | Single-binary CLI entrypoint (`serve`, `doctor`, `user`, `import-hbbs`) and phased graceful shutdown orchestrator. |
| `web/` | React 19 + TypeScript + Vite SPA console statically embedded into `cinder-api` at compile time. |

## Quick Start (Clean Clone)

### Option 1: Docker Compose (SQLite, single node)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- By default, port `21114` binds to `127.0.0.1:21114` for fronting with a TLS reverse proxy (Caddy/Nginx).
- `CINDER_BOOTSTRAP_ADMIN_*` runs **once** on an empty `users` table and records `auth.bootstrap_admin_completed` in `system_settings`. To create users manually at any time:

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Option 2: Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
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

# 3. Create the data directory, run pre-flight diagnostics, and start the server (default SQLite in ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

For systemd deployments, see [deploy/cinderdesk.service](./deploy/cinderdesk.service).

## Network Ports & Browser WebClient (HTTPS / WSS)

| Port | Protocol | Purpose |
|---|---|---|
| `21114` | TCP | HTTP API, embedded Web Console, Admin SSE (`/admin/api/events`), and Browser WebClient WebSockets (`/ws/id`, `/ws/relay`). Front with a TLS reverse proxy and configure `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | RustDesk NAT type test & online status bitmap. |
| `21116` | TCP / UDP | RustDesk rendezvous signaling (`hbbs`), registration, punch-hole, and WebRTC ICE mediation. |
| `21117` | TCP | RustDesk relay (`hbbr`). |

Health checks: `GET /healthz` (process liveness) and `GET /readyz` (storage readiness).

### Browser WebClient Remote Desktop

CinderDesk embeds a zero-plugin Browser WebClient (React + Web Worker + WebCodecs `VideoDecoder` + `OffscreenCanvas`) that connects directly to approved, online RustDesk hosts over encrypted `/ws/id` (signaling) and `/ws/relay` (data plane) WebSocket bridges:

- **TLS Requirement**: Production logins and WebClient WebSocket upgrades require HTTPS/WSS (`X-Forwarded-Proto: https` from a peer matching `CINDER_TRUSTED_PROXIES`, or loopback `127.0.0.1`/`::1` for local evaluation).
- **Reverse Proxy Configuration**: Ready-to-use templates with WebSocket Upgrade headers, unbuffered SSE streaming, and 1-hour idle timeouts are provided in [deploy/nginx.conf.example](./deploy/nginx.conf.example) and [deploy/Caddyfile.example](./deploy/Caddyfile.example).
- **Browser Requirements**: Chrome/Edge 120+, Safari 17.4+, or Firefox 130+ with WebCodecs `VideoDecoder` and `OffscreenCanvas` enabled.

### Environment Variables Reference

| Variable | Default | Description |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | Directory holding `id_ed25519`, `master.key`, and default SQLite database. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite file URL or PostgreSQL connection URI (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(unset)* | Public hostname/IP advertised for relay endpoints (`<host>:21117`) and client setup guide. |
| `CINDER_PUBLIC_WEB_URL` | *(unset)* | Public `https://` base URL of the Web Console (**required for OIDC SSO callbacks** and WebClient origin checks). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Comma-separated allowlisted relay `host:port` endpoints. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated reverse-proxy IPs or CIDRs (e.g. `127.0.0.1,::1,172.16.0.0/12`, or empty `""` to disable) trusted for rightmost-untrusted `X-Forwarded-For` and `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind address for RustDesk native ports (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind address for HTTP/WS API (`21114`). |
| `CINDER_MASTER_KEY` | *(auto-generated file)* | Hex/base64 32-byte master encryption key overriding `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Internal Prometheus `/metrics` listener (set `CINDER_DISABLE_METRICS=true` to disable; pair with `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(unset)* | One-time bootstrap admin credentials applied only on an empty `users` table. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Emergency LAN/dev-only escape hatch allowing non-`Secure` admin refresh cookies over plain HTTP (never enable on public internet). |

## Operations, Migration & Disaster Recovery

### Importing Existing `hbbs` SQLite Data

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Backup & Restore (Critical Keys + Database)

Always back up **both** the database **and** the cryptographic material inside `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** — server identity keypair trusted by RustDesk clients (losing this breaks client key verification).
2. **`master.key`** (or `CINDER_MASTER_KEY` env secret) — AEAD envelope key encrypting stored address-book passwords and secrets.
3. **Database**:
   - **SQLite**: online backup of `cinderdesk.sqlite3` (e.g., `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`).
   - **PostgreSQL**: logical dump via `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` and restore via `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

After restoring keys and database into a fresh node, verify integrity before opening traffic:

```bash
# SQLite restore check (verify identity_key public key & master_key_canary both report [ OK ])
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL restore check (pass the restored database URL explicitly)
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

> Note: On an empty database, `doctor` reports `master_key_canary` as uninitialized. Confirming a real restore requires verifying that `identity_key` prints the expected public key, `master_key_canary` confirms decryption of the stored canary (not uninitialized), and an existing encrypted record (e.g., a saved address-book entry password) decrypts cleanly after startup.

### PostgreSQL Active-Standby Failover

In PostgreSQL mode, CinderDesk acquires a session-scoped PostgreSQL advisory leader lock (`PG_LEADER_LOCK_KEY`) on startup. If the primary loses its lock session, it enters fail-closed shutdown within a bounded drain budget while a standby sharing the same `CINDER_DATABASE_URL`, `id_ed25519`, and `master.key` acquires the lock and takes over seamlessly without re-keying clients or losing encrypted secrets.

### Upgrading from `v0.5.0` to `v1.0.0` & Rollback

1. **Back up before upgrading**: snapshot the database (SQLite file or `pg_dump`) together with `id_ed25519` and `master.key`.
2. **PostgreSQL HA upgrade order**: stop or upgrade all **standby** nodes to `v1.0.0` **first**, then upgrade and start the **primary** node so migrations `0005`–`0006` execute cleanly without an older `v0.5.0` standby taking over an upgraded schema.
3. **Optional offline TOTP recovery-code migration**: existing AEAD recovery codes migrate lazily on next redemption, or can be batch-migrated immediately via `cinderdesk migrate-recovery-codes --data-dir /data`.
4. **Supported rollback**: because SQLx validates applied migration history (`0008` SQLite / `0006` PostgreSQL), rolling back to `v0.5.0` requires restoring the pre-upgrade database backup together with `id_ed25519` and `master.key` (and replaying any high-risk password resets or revocations issued after the backup point before reopening traffic).

## Development & Verification

```bash
# Frontend typecheck, lint, unit/component tests, production bundle, and budget gate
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

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](./LICENSE).
