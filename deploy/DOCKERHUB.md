# 🔥 CinderDesk

**A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), built-in STUN, enterprise RBAC/OIDC control plane, and zero-plugin WebCodecs/WebRTC Browser Remote Desktop.**

[![Latest Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](https://github.com/CinderDesk/cinderdesk/blob/main/LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](https://github.com/CinderDesk/cinderdesk)
[![Platforms](https://img.shields.io/badge/Platforms-linux%2Famd64%20%7C%20linux%2Farm64-blue.svg)](https://hub.docker.com/r/cinderdesk/cinderdesk/tags)

**GitHub:** https://github.com/CinderDesk/cinderdesk · **GHCR Mirror:** `ghcr.io/cinderdesk/cinderdesk`

---

## Highlights

- **Distroless Static Single Binary (~8 MB compressed)**: Rust signaling (`:21115`/`:21116`), built-in RFC 5389 STUN (`:21116/udp`), zero-copy TCP relay (`:21117`), HTTP/SSE/WS API (`:21114`), and statically embedded React 19 Web Console in one image with zero runtime dependencies.
- **Zero-Plugin Browser Remote Desktop (WebClient)**:
  - Runs directly inside Chrome/Edge 120+, Firefox 130+, and Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **Direct WebRTC DataChannel P2P** (with built-in STUN & DTLS fingerprint pinning) and automatic fallback to **`/ws/relay`**—end-to-end encrypted (`SignedId` + X25519 + XSalsa20-Poly1305) with a live transport badge (`WebRTC Direct` / `Relay`) and RTT/FPS/codec telemetry.
  - **Native IME / CJK Input** across macOS, Windows, and Linux targets, plus optional per-user encrypted **Remember Password** (`AES-256-GCM`).
- **Enterprise Access Control & Identity**: Admission modes (`open`, `authenticated_only`, `strict_acl`), user/device groups, `ro`/`rw`/`full` ACLs, personal & shared RustDesk address books, **RFC 6238 TOTP 2FA**, and **OIDC SSO (PKCE S256)**.
- **Dual Storage Engine**: Zero-dependency embedded **SQLite** (WAL mode) by default, or **PostgreSQL 16+** with advisory leader-lock Active-Standby HA failover.
- **10-Language UI**: English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский, Português (Brasil).

---

## Supported Tags & Architectures

All tags are published as multi-architecture OCI manifests supporting **`linux/amd64`** and **`linux/arm64`**:

| Tag Pattern | Description |
|---|---|
| `latest` | Latest stable release |
| `vX.Y.Z`, `X.Y.Z` | Exact pinned release (e.g. `1.3.1`, `v1.3.1`) |
| `X.Y` | Latest patch in minor series (e.g. `1.3`) |
| `X` | Latest release in major series (e.g. `1`) |

---

## Quick Start

### Option 1: Standalone `docker run` (SQLite)

```bash
docker run -d --name cinderdesk --restart unless-stopped \
  -p 127.0.0.1:21114:21114 \
  -p 21115:21115/tcp \
  -p 21116:21116/tcp -p 21116:21116/udp \
  -p 21117:21117/tcp \
  -e CINDER_DATA_DIR=/data \
  -e CINDER_API_BIND_IP=0.0.0.0 \
  -e CINDER_PUBLIC_HOST=rd.example.com \
  -e CINDER_PUBLIC_WEB_URL=https://rd.example.com \
  -e CINDER_TRUSTED_PROXIES=127.0.0.1,::1,172.16.0.0/12 \
  -e CINDER_BOOTSTRAP_ADMIN_USER=admin \
  -e CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026! \
  -v cinderdesk_data:/data \
  cinderdesk/cinderdesk:latest
```

### Option 2: Docker Compose (SQLite or PostgreSQL 16)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
CINDER_PUBLIC_HOST=rd.example.com
CINDER_PUBLIC_WEB_URL=https://rd.example.com
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!
EOF
chmod 600 deploy/.env

# SQLite single node (default)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d

# Or with PostgreSQL 16 (add POSTGRES_PASSWORD to deploy/.env first)
docker compose --env-file deploy/.env \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.postgres.yml up -d
```

### Verify Health & Print Server Public Key

```bash
# Confirm readiness -> {"status":"ready"}
curl -fsS http://127.0.0.1:21114/readyz && echo

# Print your RustDesk server Public Key (paste into RustDesk clients)
docker exec cinderdesk cinderdesk keygen --data-dir /data
```

### HTTPS Reverse Proxy (Required for Production Login & WebClient)

Front `127.0.0.1:21114` with HTTPS/WSS using Caddy (5 lines) or Nginx ([nginx.conf.example](https://github.com/CinderDesk/cinderdesk/blob/main/deploy/nginx.conf.example)):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

---

## Network Ports

| Port | Protocol | Exposure | Purpose |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) behind HTTPS proxy | Web Console, REST/SSE API, and WebClient WebSockets (`/ws/id`, `/ws/relay`) |
| `21115` | TCP | Public | RustDesk NAT type test & online status bitmap |
| `21116` | TCP + UDP | Public | RustDesk signaling (`hbbs`), hole-punching, WebRTC ICE, and built-in RFC 5389 STUN (`21116/udp`) |
| `21117` | TCP | Public | RustDesk encrypted TCP relay (`hbbr`) |
| `9090` | TCP | Loopback (`127.0.0.1`) | Optional internal Prometheus `/metrics` (`CINDER_DISABLE_METRICS=true` to disable) |

---

## Key Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CINDER_DATA_DIR` | `/data` | Persistent volume storing `id_ed25519`, `master.key`, and default SQLite database |
| `CINDER_PUBLIC_HOST` | *(required)* | Public hostname/IP advertised to RustDesk clients (`:21116`/`:21117`) |
| `CINDER_PUBLIC_WEB_URL` | *(required)* | Public `https://` URL of the Web Console (for OIDC SSO & WebClient origin checks) |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite path or PostgreSQL URI (`postgres://...`) |
| `CINDER_STUN_MODE` | `builtin` | Built-in RFC 5389 STUN on `:21116/udp` (`builtin`, `disabled`, or `custom`) |
| `CINDER_ICE_SERVERS` | *(unset)* | Comma-separated custom STUN/TURN URLs |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Force all sessions through the relay server |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Trusted reverse-proxy IPs/CIDRs (add `172.16.0.0/12` in Docker) |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(unset)* | One-time initial admin creation when the `users` table is empty |

---

## Documentation & Links

- **[Full README (10 Languages)](https://github.com/CinderDesk/cinderdesk/blob/main/README.md)**
- **[Production Deployment Guide](https://github.com/CinderDesk/cinderdesk/blob/main/guides/deployment.md)**
- **[RustDesk Client Setup Guide](https://github.com/CinderDesk/cinderdesk/blob/main/guides/client-setup.md)**
- **[Browser WebClient Guide](https://github.com/CinderDesk/cinderdesk/blob/main/guides/webclient.md)**
- **[Access Control, OIDC SSO & Security](https://github.com/CinderDesk/cinderdesk/blob/main/guides/sso-and-security.md)**
- **[Operations, Migration & HA Guide](https://github.com/CinderDesk/cinderdesk/blob/main/guides/operations-and-ha.md)**
- **[GitHub Releases & Prebuilt Binaries](https://github.com/CinderDesk/cinderdesk/releases)**

Licensed under [AGPL-3.0-only](https://github.com/CinderDesk/cinderdesk/blob/main/LICENSE).
