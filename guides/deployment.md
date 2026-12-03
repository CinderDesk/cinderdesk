# Production Deployment Guide

This guide covers everything required to deploy **CinderDesk** reliably in production—from firewall rules and TLS reverse proxies to Docker Compose, bare-metal `systemd`, and building from source.

---

## 1. Prerequisites & Firewall Checklist

### Minimum Requirements

- **OS**: Linux `x86_64` or `aarch64` (Debian 12/13, Ubuntu 22.04/24.04, Rocky/Alma 9, Alpine, etc.)
- **Resources**: 1 vCPU, 512 MB RAM (SQLite single node handles hundreds of concurrent peers comfortably; allocate 2+ vCPU / 2 GB RAM for high-throughput relayed video sessions or PostgreSQL HA)
- **Domain**: An `A` (and optional `AAAA`) DNS record such as `rd.example.com` pointing to your server's public IP

### Required Firewall Ports

| Port | Protocol | Source | Purpose |
|---|---|---|---|
| `80` | TCP | Public | ACME HTTP-01 challenge & HTTP → HTTPS redirect |
| `443` | TCP | Public | HTTPS/WSS reverse proxy for Web Console, Client API, SSE, and Browser WebClient |
| `21115` | TCP | Public | RustDesk NAT test & online status bitmap |
| `21116` | TCP + UDP | Public | RustDesk rendezvous signaling (`hbbs`), registration, hole-punching, and built-in RFC 5389 STUN (`21116/udp`) |
| `21117` | TCP | Public | RustDesk encrypted TCP relay (`hbbr`) |
| `21114` | TCP | **Localhost only** | CinderDesk HTTP/WS API (fronted by Caddy/Nginx; do **not** expose directly to the internet) |
| `9090` | TCP | **Localhost / Private** | Optional internal Prometheus `/metrics` endpoint |

#### Example: `ufw` (Debian / Ubuntu)

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 21115/tcp
sudo ufw allow 21116/tcp
sudo ufw allow 21116/udp
sudo ufw allow 21117/tcp
sudo ufw reload
```

#### Example: `firewalld` (RHEL / Rocky / Alma)

```bash
sudo firewall-cmd --permanent --add-port=80/tcp
sudo firewall-cmd --permanent --add-port=443/tcp
sudo firewall-cmd --permanent --add-port=21115/tcp
sudo firewall-cmd --permanent --add-port=21116/tcp
sudo firewall-cmd --permanent --add-port=21116/udp
sudo firewall-cmd --permanent --add-port=21117/tcp
sudo firewall-cmd --reload
```

---

## 2. Deployment Option A: Docker Compose (SQLite Single Node)

SQLite (WAL mode) requires zero external databases and is ideal for single-node deployments.

### Prebuilt Multi-Arch Container Images (`linux/amd64` & `linux/arm64`)

Official distroless static images are published automatically on every release to both **Docker Hub** and **GitHub Container Registry (GHCR)**:

| Registry | Image Reference | Available Tags |
|---|---|---|
| **Docker Hub** | `cinderdesk/cinderdesk:latest` | `latest`, `vX.Y.Z`, `X.Y.Z`, `X.Y`, `X` |
| **GHCR** | `ghcr.io/cinderdesk/cinderdesk:latest` | `latest`, `vX.Y.Z`, `X.Y.Z`, `X.Y`, `X` |

### 2.1 Clone and create `deploy/.env`

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Public hostname or IP advertised to RustDesk clients
CINDER_PUBLIC_HOST=rd.example.com

# External HTTPS base URL of the Web Console (no trailing slash)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Trusted reverse-proxy IPs/CIDRs (includes Docker bridge 172.16.0.0/12)
CINDER_TRUSTED_PROXIES=127.0.0.1,::1,172.16.0.0/12

# One-time initial admin bootstrap (executes ONLY when the users table is empty)
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ReplaceWith-Strong-Password-2026!

# Optional: switch container registry from Docker Hub to GHCR
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

### 2.2 Pull and start the container

```bash
# Pulls the official multi-arch image from Docker Hub (append `--build` to compile locally from source)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Quick standalone `docker run` (without cloning the repository):**
> ```bash
> docker run -d --name cinderdesk --restart unless-stopped \
>   -p 127.0.0.1:21114:21114 \
>   -p 21115:21115/tcp \
>   -p 21116:21116/tcp -p 21116:21116/udp \
>   -p 21117:21117/tcp \
>   -e CINDER_DATA_DIR=/data \
>   -e CINDER_API_BIND_IP=0.0.0.0 \
>   -e CINDER_PUBLIC_HOST=rd.example.com \
>   -e CINDER_PUBLIC_WEB_URL=https://rd.example.com \
>   -e CINDER_TRUSTED_PROXIES=127.0.0.1,::1,172.16.0.0/12 \
>   -e CINDER_BOOTSTRAP_ADMIN_USER=admin \
>   -e CINDER_BOOTSTRAP_ADMIN_PASSWORD=ReplaceWith-Strong-Password-2026! \
>   -v cinderdesk_data:/data \
>   cinderdesk/cinderdesk:latest
> ```

### 2.3 Verify startup and retrieve your Server Public Key

```bash
# Check container logs
docker compose -f deploy/docker-compose.yml logs -f --tail=50

# Confirm readiness
curl -fsS http://127.0.0.1:21114/readyz && echo

# Print the RustDesk server Public Key (base64)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

### 2.4 Post-install cleanup

After signing in as `admin`, remove `CINDER_BOOTSTRAP_ADMIN_PASSWORD` from `deploy/.env`. The bootstrap flag (`auth.bootstrap_admin_completed`) is persisted in the database so future restarts never reset or recreate accounts.

---

## 3. Deployment Option B: Docker Compose + PostgreSQL 16

Recommended for larger fleets, external managed PostgreSQL, or Active-Standby High Availability.

Add `POSTGRES_PASSWORD` (and optional `POSTGRES_USER` / `POSTGRES_DB`) to `deploy/.env`:

```bash
cat <<'EOF' >> deploy/.env
POSTGRES_USER=cinderdesk
POSTGRES_DB=cinderdesk
POSTGRES_PASSWORD=ReplaceWith-Strong-Postgres-Secret!
EOF
```

Start with the PostgreSQL overlay ([deploy/docker-compose.postgres.yml](../deploy/docker-compose.postgres.yml)):

```bash
docker compose --env-file deploy/.env \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.postgres.yml up -d
```

To use an **external managed PostgreSQL** instance instead of the bundled container, omit `docker-compose.postgres.yml` and set `CINDER_DATABASE_URL` directly in `deploy/.env`:

```env
CINDER_DATABASE_URL=postgres://cinderdesk:strong-secret@db.internal:5432/cinderdesk?sslmode=require
```

---

## 4. Deployment Option C: Bare-Metal Linux Binary + `systemd`

### 4.1 Obtain the binary

Either download a prebuilt binary from [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases) or compile from source:

```bash
# Prerequisites: Rust stable, protoc, Node.js 22+, pnpm
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Build embedded React Web Console assets first
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Build the single release binary
cargo build --release --locked --bin cinderdesk
```

### 4.2 Install binary, system user, and directories

```bash
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

### 4.3 Create `/etc/cinderdesk/cinderdesk.env`

```bash
sudo tee /etc/cinderdesk/cinderdesk.env >/dev/null <<'EOF'
CINDER_DATA_DIR=/var/lib/cinderdesk
CINDER_PUBLIC_HOST=rd.example.com
CINDER_PUBLIC_WEB_URL=https://rd.example.com
CINDER_BIND_IP=0.0.0.0
CINDER_API_BIND_IP=127.0.0.1
CINDER_API_PORT=21114
CINDER_TRUSTED_PROXIES=127.0.0.1,::1
# Optional: external PostgreSQL
# CINDER_DATABASE_URL=postgres://cinderdesk:secret@127.0.0.1:5432/cinderdesk
EOF
sudo chown root:cinderdesk /etc/cinderdesk/cinderdesk.env
sudo chmod 640 /etc/cinderdesk/cinderdesk.env
```

### 4.4 Initialize keys, create admin user, run `doctor`, and enable `systemd`

```bash
# Generate server Ed25519 keypair and print Public Key
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Create initial admin account (hidden interactive password prompt)
sudo -u cinderdesk cinderdesk user create \
  --data-dir /var/lib/cinderdesk \
  --username admin \
  --role admin

# Pre-flight validation of keys, database, permissions, and port availability
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Install hardened systemd unit
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk

# Verify service & logs
sudo systemctl status cinderdesk
sudo journalctl -u cinderdesk -n 50 --no-pager
```

---

## 5. HTTPS Reverse Proxy Configuration

CinderDesk's Web Console uses `Secure; HttpOnly; SameSite=Lax` refresh cookies, and the Browser WebClient requires `WSS` (`https://` origin + `X-Forwarded-Proto: https`). Always place a TLS-terminating reverse proxy in front of `127.0.0.1:21114`.

### Option 1: Caddy (Recommended — Zero-Config Let's Encrypt TLS)

See [deploy/Caddyfile.example](../deploy/Caddyfile.example):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        # Required: disable response buffering for Admin SSE (/admin/api/events)
        # and Browser WebClient WebSocket frames (/ws/id, /ws/relay)
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

### Option 2: Nginx

See [deploy/nginx.conf.example](../deploy/nginx.conf.example) for the complete production template. Key requirements:

1. **WebSocket Upgrade on `/ws/id` and `/ws/relay`** with `proxy_http_version 1.1`, `Upgrade`/`Connection` headers, `proxy_buffering off`, and `proxy_read_timeout 3600s` (prevents 60s disconnects during idle remote desktop viewing).
2. **Unbuffered SSE on `/admin/api/events`** with `proxy_buffering off`, `proxy_cache off`, `Connection ""`, and `proxy_read_timeout 3600s`.
3. **Preserve `Host` and client IP**: pass `Host $http_host`, `X-Forwarded-Proto https`, and `X-Forwarded-For $remote_addr`.
4. **Match `CINDER_TRUSTED_PROXIES`**: ensure the IP address from which Nginx connects to CinderDesk (`127.0.0.1`, `::1`, or your Docker bridge subnet `172.16.0.0/12`) is listed in `CINDER_TRUSTED_PROXIES`.

### Using Cloudflare or Another CDN in Front of Caddy/Nginx

- RustDesk native ports (`21115`, `21116`, `21117`) are **non-HTTP TCP/UDP protocols** and cannot pass through Cloudflare HTTP proxying (orange cloud).
- Best practice: keep `rd.example.com` as **DNS-only (grey cloud)**, or use a separate DNS-only hostname for `CINDER_PUBLIC_HOST` (`signal.example.com`) and a proxied hostname for `CINDER_PUBLIC_WEB_URL` (`console.example.com`).
- If fronting the Web Console behind a trusted CDN, configure `set_real_ip_from` in Nginx and include your proxy IP/CIDR in `CINDER_TRUSTED_PROXIES`.

---

## 6. LAN-Only / Internal Evaluation Mode (No HTTPS)

For isolated lab testing on a private LAN without a domain or TLS certificate:

- Access directly via loopback `http://127.0.0.1:21114` (works out of the box without extra flags), **or**
- Set `CINDER_API_BIND_IP=0.0.0.0` and `CINDER_ALLOW_INSECURE_COOKIES=true` for LAN IP access.

> **Warning**: Never enable `CINDER_ALLOW_INSECURE_COOKIES=true` on a public-facing server. Additionally, browsers restrict WebCodecs/clipboard APIs to **secure contexts** (`https://` or `http://localhost` / `http://127.0.0.1`), so Browser WebClient requires HTTPS when accessed over a LAN IP.
