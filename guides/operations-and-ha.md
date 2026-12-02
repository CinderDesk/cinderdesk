# Operations, Migration, Monitoring & High Availability

This runbook documents day-2 operations for CinderDesk: CLI commands, environment variables, migrating from upstream `hbbs`, backup/restore, PostgreSQL Active-Standby failover, upgrades, and Prometheus monitoring.

---

## 1. CLI Command Reference

All commands accept `--data-dir` (or `CINDER_DATA_DIR`), `--database-url` (or `CINDER_DATABASE_URL`), and `--master-key` (or `CINDER_MASTER_KEY`).

| Command | Description |
|---|---|
| `cinderdesk serve [FLAGS]` | Start embedded signaling (`:21115`, `:21116`), relay (`:21117`), HTTP/WS/SSE API (`:21114`), and optional internal `/metrics` (`:9090`). |
| `cinderdesk doctor [--skip-port-checks] [--json]` | Validate config, key permissions (`0600`), `master.key` canary, DB connectivity, PostgreSQL leader lock, and bind port availability. |
| `cinderdesk keygen --data-dir <DIR>` | Generate (if missing) or inspect libsodium-format `id_ed25519` / `id_ed25519.pub` and print the base64 Public Key. |
| `cinderdesk migrate` | Run database schema migrations and exit (useful for CI/CD pre-deploy hooks). |
| `cinderdesk user create --username <U> [--role admin\|operator\|user] [--password-stdin] [--must-change-password]` | Create a local user account. Omit `--password` for a secure hidden prompt. |
| `cinderdesk user set-password --username <U> [--password-stdin] [--must-change-password]` | Reset a user's password and immediately revoke all active sessions/tokens. |
| `cinderdesk user reset-2fa --username <U>` | Disable a user's TOTP 2FA and revoke active sessions & MFA challenges. |
| `cinderdesk import-hbbs <db_v2.sqlite3> [--overwrite-pk]` | Idempotently import peer records from an upstream `rustdesk-server` (`hbbs`) SQLite database. |
| `cinderdesk migrate-recovery-codes` | Offline-migrate any legacy AEAD-encrypted TOTP recovery codes to salted Argon2id hashes. |

---

## 2. Complete Environment Variables Reference

| Variable | Default | Description |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | Data directory holding `id_ed25519`, `id_ed25519.pub`, `master.key`, and default SQLite DB. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | Database URL (`sqlite://...` or `postgres://...`). |
| `CINDER_DB_PATH` | `<data-dir>/cinderdesk.sqlite3` | Explicit SQLite file path (overridden by `CINDER_DATABASE_URL`). |
| `CINDER_MASTER_KEY` | *(file `<data-dir>/master.key`)* | 32-byte hex or base64 master encryption key. |
| `CINDER_PUBLIC_HOST` | *(unset)* | Public hostname/IP advertised for relay endpoints (`<host>:21117`) and Setup Guide. |
| `CINDER_PUBLIC_WEB_URL` | *(unset)* | Public `https://` base URL of the Web Console (required for OIDC SSO callbacks and WebClient Origin checks). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Comma-separated allowlisted relay `host:port` endpoints. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Force all RustDesk peer connections through the relay server. |
| `CINDER_STUN_MODE` | `builtin` | Built-in RFC 5389 STUN responder on `:21116/udp`: `builtin` (default, zero third-party traffic), `disabled`, or `custom`. |
| `CINDER_ICE_SERVERS` | *(unset)* | Comma-separated custom STUN/TURN URLs (required when `CINDER_STUN_MODE=custom`; optional TURN add-on in `builtin` mode). |
| `CINDER_RELAY_ARRIVAL_GRACE_MS` | `500` | Relay ticket pairing arrival grace window (milliseconds). |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind IP for RustDesk native ports (`21115`, `21116`, `21117`). |
| `CINDER_NAT_PORT` | `21115` | NAT test & online query TCP port. |
| `CINDER_RENDEZVOUS_PORT` | `21116` | Rendezvous signaling TCP/UDP port. |
| `CINDER_RELAY_PORT` | `21117` | Encrypted relay TCP port. |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind IP for HTTP/SSE/WS API (`21114`). |
| `CINDER_API_PORT` | `21114` | HTTP/SSE/WS API & Web Console port. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated trusted reverse-proxy IPs or CIDRs for `X-Forwarded-For` / `X-Forwarded-Proto`. |
| `CINDER_METRICS_BIND_IP` | `127.0.0.1` | Bind IP for internal Prometheus `/metrics` listener. |
| `CINDER_METRICS_PORT` | `9090` | Port for internal Prometheus `/metrics` listener. |
| `CINDER_METRICS_TOKEN` | *(unset)* | Optional bearer token required on `GET /metrics` (`Authorization: Bearer <token>`). |
| `CINDER_DISABLE_METRICS` | `false` | Set `true` to disable the `/metrics` HTTP listener completely. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(unset)* | Comma-separated exact OIDC IdP hostnames permitted to resolve to private/loopback IPs. |
| `CINDER_BOOTSTRAP_ADMIN_USER` | *(unset)* | One-time initial admin username (runs only on an empty `users` table). |
| `CINDER_BOOTSTRAP_ADMIN_PASSWORD` | *(unset)* | One-time initial admin password (must satisfy password policy). |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Emergency LAN/dev-only flag allowing non-`Secure` cookies over plain HTTP. |
| `RUST_LOG` | `info` | Tracing filter (e.g. `info`, `debug`, `cinder_signal=debug,cinder_api=debug`). |

---

## 3. Migrating from Upstream `rustdesk-server` (`hbbs` + `hbbr`)

You can migrate an existing `hbbs` fleet to CinderDesk **without reconfiguring a single RustDesk client** by preserving your existing `id_ed25519` keypair:

1. **Stop `hbbs` and `hbbr`** on your server (so ports `21115`–`21117` are free and `db_v2.sqlite3` is quiescent).
2. **Copy your existing `id_ed25519` and `id_ed25519.pub`** into CinderDesk's `CINDER_DATA_DIR` with `0600` permissions:
   ```bash
   cp /path/to/hbbs/id_ed25519 /var/lib/cinderdesk/id_ed25519
   cp /path/to/hbbs/id_ed25519.pub /var/lib/cinderdesk/id_ed25519.pub
   chmod 600 /var/lib/cinderdesk/id_ed25519
   chown cinderdesk:cinderdesk /var/lib/cinderdesk/id_ed25519*
   ```
3. **Import registered peers** from `db_v2.sqlite3`:
   ```bash
   sudo -u cinderdesk cinderdesk import-hbbs --data-dir /var/lib/cinderdesk /path/to/hbbs/db_v2.sqlite3
   ```
   *(Pass `--overwrite-pk` only if you intentionally want imported public keys to replace conflicting existing entries.)*
4. **Verify keys and start CinderDesk**:
   ```bash
   sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk
   sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk
   sudo systemctl start cinderdesk
   ```
5. Existing RustDesk clients will reconnect automatically within seconds using the exact same Public Key.

---

## 4. Backup & Disaster Recovery

Always back up **three artifacts together**:

1. `<data-dir>/id_ed25519` and `<data-dir>/id_ed25519.pub`
2. `<data-dir>/master.key` (or record your `CINDER_MASTER_KEY` secret in your vault)
3. The database:
   - **SQLite (online hot backup, WAL-safe)**:
     ```bash
     sqlite3 /var/lib/cinderdesk/cinderdesk.sqlite3 ".backup '/backup/cinderdesk-$(date +%F).sqlite3'"
     ```
   - **PostgreSQL**:
     ```bash
     pg_dump --format=custom "$CINDER_DATABASE_URL" > "/backup/cinderdesk-$(date +%F).dump"
     ```

### Restore Verification

Before exposing a restored node to live traffic, always verify cryptographic canary & schema integrity with `cinderdesk doctor`:

```bash
# SQLite
cinderdesk doctor --data-dir /var/lib/cinderdesk --skip-port-checks

# PostgreSQL
pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" /backup/cinderdesk.dump
cinderdesk doctor --data-dir /var/lib/cinderdesk --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

---

## 5. PostgreSQL 16 Active-Standby High Availability

When configured with `CINDER_DATABASE_URL=postgres://...`, CinderDesk coordinates active-standby failover using a session-scoped PostgreSQL advisory leader lock (`PG_LEADER_LOCK_KEY`):

- **Shared requirements across primary and standby nodes**:
  - Same `CINDER_DATABASE_URL`
  - Identical `id_ed25519` / `id_ed25519.pub`
  - Identical `master.key` (or `CINDER_MASTER_KEY`)
- **Failover behavior**:
  - The active primary holds the advisory lock and serves traffic (`GET /readyz` returns `200`).
  - Standby nodes probe with non-blocking `pg_try_advisory_lock`: when the primary already holds the lock, a standby exits cleanly and is automatically retried on a short backoff by `systemd` (`Restart=on-failure`) or Docker (`restart: unless-stopped`).
  - If the primary loses its lock session or database connectivity, it executes a fail-closed graceful drain so split-brain signaling cannot occur, while a standby immediately acquires the lock on its next retry and takes over.

### Upgrading (`v0.5.0` → `v1.0.0` and Future Releases)

1. Take a full backup of the database, `id_ed25519`, and `master.key`.
2. **PostgreSQL HA order**: stop or upgrade all **standby** nodes first, then upgrade and restart the **primary** node so schema migrations execute once cleanly without lock contention.
3. *(Optional)* Run `cinderdesk migrate-recovery-codes --data-dir /data` to eagerly upgrade legacy recovery codes (otherwise migrated lazily on next use).
4. **Rollback**: restore the pre-upgrade database backup together with `id_ed25519` and `master.key`, then start the previous binary.

---

## 6. Health Checks & Prometheus Monitoring

### Health Endpoints (`:21114`)

- `GET /healthz` — Process liveness check (returns `200 OK` whenever the HTTP server is up).
- `GET /readyz` — Readiness probe verifying storage connectivity and active status (returns `{"status":"ready"}` with `200 OK`, or `503` while draining/not ready).

### Prometheus Metrics (`:9090`)

By default, CinderDesk exposes Prometheus metrics on `http://127.0.0.1:9090/metrics` (never bound publicly unless you change `CINDER_METRICS_BIND_IP`).

To require bearer authentication when scraping over a private monitoring network:

```env
CINDER_METRICS_BIND_IP=10.0.0.5
CINDER_METRICS_PORT=9090
CINDER_METRICS_TOKEN=super-secret-scrape-token
```

Example Prometheus scrape job:

```yaml
scrape_configs:
  - job_name: cinderdesk
    static_configs:
      - targets: ["10.0.0.5:9090"]
    authorization:
      type: Bearer
      credentials: super-secret-scrape-token
```
