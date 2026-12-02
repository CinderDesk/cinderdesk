# Troubleshooting & FAQ

This guide covers the most common setup and runtime issues when deploying and operating CinderDesk.

---

## 1. Run `cinderdesk doctor` First

Before diving into logs, run the built-in diagnostic command:

```bash
# Bare metal (while server is already running)
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk --skip-port-checks

# Docker Compose
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk doctor --data-dir /data --skip-port-checks
```

Add `--json` for machine-readable output. `doctor` verifies key file permissions (`0600`), `master.key` canary decryption, database schema status, PostgreSQL leader lock, and bind port availability.

---

## 2. Web Console Login Fails or Loops Immediately Back to Login

**Symptom**: Entering valid credentials returns `200`, or the page reloads back to the login screen immediately (or browser DevTools shows a `Set-Cookie` warning).

**Root Cause**: CinderDesk sets `Secure` refresh cookies by default and only considers a request HTTPS when either:
1. It arrives over loopback (`127.0.0.1` / `::1`) directly, **or**
2. A reverse proxy listed in `CINDER_TRUSTED_PROXIES` forwards `X-Forwarded-Proto: https`.

**Fix**:
1. Confirm your reverse proxy sends `X-Forwarded-Proto: https` (see [deploy/Caddyfile.example](../deploy/Caddyfile.example) and [deploy/nginx.conf.example](../deploy/nginx.conf.example)).
2. Verify `CINDER_TRUSTED_PROXIES` includes the exact source IP of your reverse proxy (e.g. `127.0.0.1,::1` for host proxy, or `172.16.0.0/12` for Docker bridge).
3. Ensure `CINDER_PUBLIC_WEB_URL` matches the exact `https://` origin in your browser's address bar.

---

## 3. Browser WebClient Fails to Connect (WebSocket `1006` / Origin Rejected / Disconnects After 60s)

**Symptom**: Clicking **Connect (Web)** fails with a WebSocket error (`1006`), `403 Forbidden`, or drops after ~60 seconds of inactivity.

**Checklist**:
1. **Origin Mismatch (`403`)**: Verify `CINDER_PUBLIC_WEB_URL` matches your browser URL exactly (including scheme `https://` and any non-default port) and your reverse proxy forwards `Host $http_host`.
2. **Missing WebSocket Upgrade Headers**: In Nginx, ensure `/ws/id` and `/ws/relay` include `proxy_http_version 1.1`, `Upgrade $http_upgrade`, and `Connection $connection_upgrade`.
3. **60-Second Timeout**: Default Nginx `proxy_read_timeout` is `60s`. Increase `proxy_read_timeout 3600s` and `proxy_send_timeout 3600s` on `/ws/id`, `/ws/relay`, and `/admin/api/events`.
4. **Buffering Breaking SSE / WebSocket Frames**: Set `proxy_buffering off` in Nginx or `flush_interval -1` in Caddy.
5. **Browser Support**: Ensure you are on Chrome/Edge 120+, Firefox 130+, or Safari 17.4+ over `https://` (WebCodecs `VideoDecoder` requires a secure context).

---

## 4. RustDesk Client Shows "Not Ready" or "Key Mismatch"

**Checklist**:
1. **Verify Public Key**: Run `cinderdesk keygen --data-dir /data` and verify the base64 key matches the **Key** field in RustDesk **Settings → Network → ID/Relay Server** with no extra spaces or line breaks.
2. **Verify Firewall Ports**: Confirm `21115/tcp`, `21116/tcp`, `21116/udp`, and `21117/tcp` are open on **both** the host OS firewall (`ufw`/`firewalld`) **and** your cloud provider's security group.
3. **Cloudflare Orange Cloud**: RustDesk native ports (`21115`–`21117`) cannot traverse Cloudflare HTTP proxy. Ensure `CINDER_PUBLIC_HOST` resolves directly to your server's real IP (grey cloud / DNS-only).
4. **Check `CINDER_PUBLIC_HOST`**: Must be your server's external domain/IP—never `127.0.0.1` or `localhost` for remote endpoints.

---

## 5. Connections Always Use Relay Instead of Direct P2P

### For Native RustDesk Clients (`1.4.1+` / `1.5.x`)
- Confirm **`21116/udp`** is open inbound on your firewall (UDP hole-punching & NAT discovery rely on `21116/udp`).
- Confirm `CINDER_ALWAYS_USE_RELAY` is `false` (and "Always use relay" is unchecked on the RustDesk client).
- Note: If both peers sit behind **Symmetric NAT** (common on mobile carrier CGNAT and strict corporate firewalls), hole-punching cannot succeed and RustDesk intentionally falls back to `:21117` relay.

### For Browser WebClient
- Browser WebClient currently tunnels E2EE traffic over `/ws/relay` by design because browsers cannot open raw UDP/TCP sockets for legacy hole-punching. Direct WebRTC DataChannel P2P for RustDesk `1.5.x` hosts is planned for the next development phase.

---

## 6. Startup Fails with `master.key` Canary Mismatch

**Symptom**: CinderDesk refuses to start with an error indicating missing or mismatched `master.key`.

**Cause**: The database was initialized with a different `master.key` (or `CINDER_MASTER_KEY`), and CinderDesk intentionally fails closed so it does not overwrite or corrupt encrypted secrets.

**Fix**:
- Restore the original `<data-dir>/master.key` (permissions `0600`) or set the original `CINDER_MASTER_KEY` environment variable.
- If this is a brand-new disposable test environment with no valuable data, remove the old database file and let CinderDesk initialize cleanly.

---

## 7. OIDC Login Fails with "SSRF Blocked" or "Redirect URI Mismatch"

- **Redirect URI Mismatch**: Confirm both exact URLs are registered in your IdP:
  - `https://<your-domain>/admin/api/auth/oidc/callback`
  - `https://<your-domain>/api/oidc/callback`
- **SSRF Blocked**: If your IdP is hosted on an internal LAN/VPN IP (`10.x`, `172.16-31.x`, `192.168.x`, `127.x`), add its exact hostname to `CINDER_OIDC_ALLOW_PRIVATE_HOSTS`.

---

## 8. Enabling Verbose Debug Logs

Set `RUST_LOG` temporarily to capture detailed signaling, API, or relay traces:

```bash
# systemd: add to /etc/cinderdesk/cinderdesk.env and restart
RUST_LOG=info,cinder_signal=debug,cinder_api=debug

# Docker Compose: inspect live logs
docker compose -f deploy/docker-compose.yml logs -f --tail=200 cinderdesk
```
