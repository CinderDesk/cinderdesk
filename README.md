<div align="center">

<img src="./assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), enterprise control plane, and embedded zero-plugin Browser Remote Desktop console.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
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

<p>
  <a href="#quick-start">Quick Start</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#network-ports--firewall">Ports &amp; Firewall</a> •
  <a href="#connecting-your-first-rustdesk-client">Client Setup</a> •
  <a href="#environment-variables-reference">Configuration</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/screenshots/overview-light.png" />
  <img src="./assets/screenshots/overview-dark.png" alt="CinderDesk Web Console Overview" width="100%" />
</picture>

</div>

---

## Overview

**CinderDesk** combines a wire-compatible RustDesk signaling & relay server (`1.4.1+` / `1.5.x`) with a native Rust HTTP/WebSocket API, enterprise RBAC/ACL control plane, and a statically embedded React 19 Web Console + WebCodecs Browser Remote Desktop—compiled into **one zero-runtime-dependency binary**.

### Key Highlights

- **Single Binary, Zero Runtime Dependencies**: Rust signaling (`:21115`/`:21116`), built-in RFC 5389 STUN (`:21116/udp`), zero-copy TCP relay (`:21117`), HTTP/SSE/WS API (`:21114`), and statically embedded React 19 UI in a single ~15 MB static binary—published as multi-arch (`linux/amd64`, `linux/arm64`) images on **Docker Hub** (`cinderdesk/cinderdesk`) & **GHCR** (`ghcr.io/cinderdesk/cinderdesk`), plus prebuilt static binaries on GitHub Releases.
- **Built-in Browser Remote Desktop (WebClient)**:
  - Zero-plugin remote desktop directly inside Chrome/Edge 120+, Firefox 130+, and Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **Direct WebRTC DataChannel P2P + Seamless `/ws/relay` Fallback**: Automatic P2P hole-punching with RustDesk `1.5.x` hosts using the built-in STUN server and DTLS fingerprint pinning, automatic fallback to `/ws/relay` for `1.4.x` or symmetric NATs, end-to-end encrypted with KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305), and a live **Transport Badge** (`WebRTC Direct` / `Relay`) + RTT/FPS/codec telemetry in the toolbar.
  - **Full Native IME / CJK Input & Encrypted Saved Passwords**: Native browser IME composition (`compositionend` / Unicode `KeyEvent::chr`) works seamlessly on macOS, Windows, and Linux targets; optional per-user, per-device **Remember Password** encrypted at rest with AES-256-GCM (`master.key`).
  - Floating non-intrusive **Options** & **Clipboard** popovers: mouse wheel invert (natural scroll), wheel scroll speed (`0.5×–2×`), Ctrl/Cmd swap, image quality (`Low`/`Balanced`/`Best`), max FPS (`Auto`/`30`/`60`), preferred video codec (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), multi-monitor switcher, remote cursor toggle, lock on disconnect, block remote input, privacy mode, screen refresh, and lock remote screen.
- **10-Language Web Console & WebClient (Lazy-Loaded i18n)**:
  - Native support for **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский, and Português (Brasil)** with automatic browser locale detection and zero initial-bundle bloat.
- **Enterprise Access Control & Identity**:
  - Three admission modes (`open`, `authenticated_only`, `strict_acl`), user groups, device groups, `ro`/`rw`/`full` ACLs, and personal/shared RustDesk address books.
  - Local accounts with configurable Unicode password policies, **RFC 6238 TOTP 2FA** + single-use recovery codes, and **OIDC Single Sign-On (PKCE S256)** with JIT provisioning.
- **Real-Time Fleet & Accurate Audit Logs**:
  - Live SSE presence stream, active relay session monitor with instant kick, and session-centric connection/file/security audit logs featuring server-verified WebClient WebRTC & Relay attribution, live active transport enrichment (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), automatic stale/zombie session sealing, and CSV/JSON export.
- **Dual Storage Engine & HA Failover**:
  - Embedded **SQLite** (WAL mode, zero external services) for single-node deployments, or **PostgreSQL 16+** with advisory leader-lock active-standby failover for high availability.
- **Hardened Cryptography**:
  - Pure-Rust libsodium-compatible `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zero `RUSTSEC` advisories) and AEAD `master.key` secret envelope.

---

## Documentation

| Guide | What You Will Learn |
|---|---|
| **[Production Deployment Guide](./guides/deployment.md)** | Docker Compose (SQLite & PostgreSQL 16), bare-metal Linux + `systemd`, source builds, firewall rules, and Caddy/Nginx HTTPS reverse proxies. |
| **[RustDesk Client Setup Guide](./guides/client-setup.md)** | Configuring Windows, macOS, Linux, iOS, and Android RustDesk clients, retrieving your Public Key, signing in, and syncing address books. |
| **[Browser WebClient Guide](./guides/webclient.md)** | Browser compatibility, E2EE & WebRTC P2P + `/ws/relay` fallback architecture, native IME input, encrypted saved passwords, and floating Options & Clipboard controls. |
| **[Access Control, OIDC SSO & Security](./guides/sso-and-security.md)** | Admission modes, RBAC/ACL rules, OIDC SSO callback URLs & IdP examples (Authentik, Keycloak, Entra ID, Google), TOTP 2FA, and CLI recovery. |
| **[Operations, Migration & HA Guide](./guides/operations-and-ha.md)** | Complete CLI & environment variable reference, migrating from `hbbs`, backup/restore, PostgreSQL Active-Standby HA, and Prometheus metrics. |
| **[Troubleshooting & FAQ](./guides/troubleshooting.md)** | Diagnosing key mismatches, reverse-proxy cookie/WebSocket errors, relay vs. direct P2P behavior, and `cinderdesk doctor` diagnostics. |

---

## Quick Start

Follow this step-by-step guide to go from a fresh Linux server to a live HTTPS CinderDesk instance with your first connected RustDesk device in under 5 minutes.

### Before You Begin

1. **DNS Record**: Point a domain name (e.g. `rd.example.com`) to your server's public IPv4 (and optional IPv6) address.
2. **Firewall Rules**: Open the following inbound ports on your server/cloud security group:
   - `80/tcp`, `443/tcp` — TLS reverse proxy (Caddy or Nginx) for Web Console, Client API, and Browser WebClient (`HTTPS`/`WSS`).
   - `21115/tcp` — RustDesk NAT test & online status bitmap.
   - `21116/tcp` **and** `21116/udp` — RustDesk rendezvous signaling (`hbbs`) & hole-punching.
   - `21117/tcp` — RustDesk encrypted relay (`hbbr`).
   - *(Keep `21114/tcp` bound to `127.0.0.1` so only your local TLS reverse proxy can reach it.)*

---

### Method A: Docker Compose (Recommended — SQLite Single Node)

Official multi-arch (`linux/amd64` + `linux/arm64`) distroless images are published on both **Docker Hub** (`cinderdesk/cinderdesk:latest`) and **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`).

#### Step 1: Clone the repository and create your `.env` file

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Public domain or IP that RustDesk clients use for ID/Relay (:21116/:21117)
CINDER_PUBLIC_HOST=rd.example.com

# Public HTTPS URL of the Web Console (required for OIDC SSO & WebClient Origin checks)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# One-time initial admin account (applied ONLY once when the users table is empty)
# Must be at least 12 characters with mixed character classes
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Optional: pull from GHCR instead of Docker Hub
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Step 2: Pull and start CinderDesk

```bash
# Pulls the official multi-arch image from Docker Hub (append `--build` to compile locally from source)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Want PostgreSQL 16 instead of SQLite?** Add `POSTGRES_PASSWORD=<strong-db-secret>` to `deploy/.env` and overlay the Postgres compose file:
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **Prefer a quick one-liner without cloning?** Run `docker pull cinderdesk/cinderdesk:latest` (see [guides/deployment.md](./guides/deployment.md) for the standalone `docker run` snippet).

#### Step 3: Verify health and retrieve your Server Public Key

```bash
# 1. Confirm CinderDesk is ready (should return {"status":"ready"})
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Print your RustDesk server Public Key (you will paste this into RustDesk clients)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Step 4: Front port `21114` with HTTPS (Caddy — automatic Let's Encrypt TLS)

Production logins and Browser WebClient connections require HTTPS/WSS. Using [Caddy](https://caddyserver.com/) takes 5 lines (see [deploy/Caddyfile.example](./deploy/Caddyfile.example) or [deploy/nginx.conf.example](./deploy/nginx.conf.example) for Nginx):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Reload Caddy, then verify HTTPS end-to-end:

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Step 5: Log in to the Web Console

1. Open `https://rd.example.com` in your browser and sign in with `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`.
2. Switch the UI language at any time from the top-right globe menu (10 languages supported).
3. *(Optional)* Remove `CINDER_BOOTSTRAP_ADMIN_PASSWORD` from `deploy/.env` after your first login. To create users manually at any time inside the distroless container (pass passwords via `--password-stdin` to avoid TTY echo):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Method B: Single Binary + `systemd` (Bare-Metal Linux)

If you prefer running CinderDesk natively without Docker:

#### Option B1 — Download a prebuilt release binary (fastest)

Download the static binary tarball (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or `aarch64-apple-darwin`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest):

```bash
# Example for Linux x86_64 (replace v1.1.1 with the latest release tag)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Option B2 — Build from source

**Prerequisites**: Rust stable toolchain, `protoc` (Protocol Buffers compiler), Node.js 22+, and `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Build the embedded React Web Console (required before compiling `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compile the single release binary
cargo build --release --locked --bin cinderdesk

# 3. Install binary and create service user + data directory
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Create `/etc/cinderdesk/cinderdesk.env`:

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

Initialize keys, create your first admin, run diagnostics, and start `systemd`:

```bash
# Generate server keypair & print Public Key
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Create initial admin account (prompts interactively for hidden password)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Validate keys, database, and ports before starting
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Install & start systemd unit
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

Then configure Caddy or Nginx as shown in [Step 4](#step-4-front-port-21114-with-https-caddy--automatic-lets-encrypt-tls) (or see [guides/deployment.md](./guides/deployment.md) for full details).

---

### Local Evaluation (Loopback Only, No TLS Proxy)

For a quick local test on your own machine (HTTP allowed on `127.0.0.1` / `localhost`):

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Then open `http://127.0.0.1:21114`.

---

## Connecting Your First RustDesk Client

Once CinderDesk is running, open the **Setup Guide** page in the Web Console (`https://rd.example.com`)—it displays your exact server parameters with one-click **Copy** buttons.

Enter these four fields in **RustDesk → Settings → Network → ID/Relay Server**:

| RustDesk Client Field | Value |
|---|---|
| **ID Server** | `rd.example.com` *(defaults to port `21116`)* |
| **Relay Server** | `rd.example.com` *(defaults to port `21117`)* |
| **API Server** | `https://rd.example.com` |
| **Key** | Output of `cinderdesk keygen --data-dir /data` *(or `<data-dir>/id_ed25519.pub`)* |

After saving, the RustDesk client shows **"Ready"** at the bottom and appears immediately in the **Fleet** view of your Web Console. Click **Connect (Web)** on any online device to open an end-to-end encrypted remote desktop session right in your browser.

For mobile clients, client login, address book sync, and admission policies, see [guides/client-setup.md](./guides/client-setup.md).

---

## Network Ports & Firewall

| Port | Protocol | Exposure | Purpose |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) behind Caddy/Nginx | HTTP API, embedded Web Console, Admin SSE (`/admin/api/events`), and Browser WebClient WebSockets (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Public | RustDesk NAT type test & online status bitmap. |
| `21116` | TCP / UDP | Public | RustDesk rendezvous signaling (`hbbs`), peer registration, hole-punching, WebRTC ICE mediation, and built-in RFC 5389 STUN (`:21116/udp`). |
| `21117` | TCP | Public | RustDesk encrypted TCP relay (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Optional internal Prometheus `/metrics` listener (disable with `CINDER_DISABLE_METRICS=true`). |

Health endpoints: `GET /healthz` (process liveness) and `GET /readyz` (database & runtime readiness).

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
| `crates/cinderdesk` | Single-binary CLI entrypoint (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) and phased graceful shutdown orchestrator. |
| `web/` | React 19 + TypeScript + Vite SPA console & lazy-loaded WebClient statically embedded into `cinder-api` at compile time. |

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
| `CINDER_DATA_DIR` | `.` | Directory holding `id_ed25519`, `master.key`, and default SQLite database. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite file URL or PostgreSQL connection URI (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(unset)* | Public hostname/IP advertised for relay endpoints (`<host>:21117`) and client setup guide. |
| `CINDER_PUBLIC_WEB_URL` | *(unset)* | Public `https://` base URL of the Web Console (**required for OIDC SSO callbacks** and WebClient origin checks). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Comma-separated allowlisted relay `host:port` endpoints. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Force all RustDesk peer connections through the relay server. |
| `CINDER_STUN_MODE` | `builtin` | Built-in RFC 5389 STUN mode on `:21116/udp`: `builtin` (default, zero third-party STUN), `disabled`, or `custom`. |
| `CINDER_ICE_SERVERS` | *(unset)* | Comma-separated custom STUN/TURN URLs (required when `CINDER_STUN_MODE=custom`; optional TURN add-on in `builtin` mode). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Comma-separated reverse-proxy IPs or CIDRs trusted for rightmost-untrusted `X-Forwarded-For` and `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind address for RustDesk native ports (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind address for HTTP/WS API (`21114`). |
| `CINDER_MASTER_KEY` | *(auto-generated file)* | Hex/base64 32-byte master encryption key overriding `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Internal Prometheus `/metrics` listener (disable with `CINDER_DISABLE_METRICS=true`; optionally protect with `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(unset)* | One-time bootstrap admin credentials applied only on an empty `users` table. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(unset)* | Comma-separated internal IdP hostnames permitted to resolve to private/loopback IPs for corporate OIDC SSO. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Emergency LAN/dev-only escape hatch allowing non-`Secure` admin refresh cookies over plain HTTP (never enable on public internet). |

For the full list of CLI subcommands, backup/restore procedures, `hbbs` migration, and PostgreSQL HA failover, see [guides/operations-and-ha.md](./guides/operations-and-ha.md).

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
