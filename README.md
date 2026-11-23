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

## Network Ports

| Port | Protocol | Purpose |
|---|---|---|
| `21114` | TCP | HTTP API + embedded Web Console (front with TLS reverse proxy; set `CINDER_TRUSTED_PROXIES`). |
| `21115` | TCP | RustDesk NAT type test & online status bitmap. |
| `21116` | TCP / UDP | RustDesk rendezvous signaling (`hbbs`), registration, punch-hole, and WebRTC ICE mediation. |
| `21117` | TCP | RustDesk relay (`hbbr`). |

Health checks: `GET /healthz` (process liveness) and `GET /readyz` (storage readiness).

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

## Development & Verification

```bash
# Frontend lint, unit tests, and production bundle
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build

# Rust formatting, strict clippy, and full test suite (SQLite)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Optional: include real PostgreSQL 16 dual-engine conformance, ACL, signaling & HA failover suites
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --workspace -- --nocapture
```

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](./LICENSE).
