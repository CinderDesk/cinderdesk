<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**Ein reiner Rust-RustDesk-Server (`hbbs` + `hbbr`) in einer einzigen Binärdatei, eine Enterprise-Control-Plane und eine eingebettete, pluginfreie Browser-Remote-Desktop-Konsole.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
[![Lizenz: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk-Protokoll](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#überblick)
[![Sprachen](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#internationalisierung-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <strong>Deutsch</strong> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

<p>
  <a href="#schnellstart">Schnellstart</a> •
  <a href="#dokumentation">Dokumentation</a> •
  <a href="#netzwerkports--firewall">Ports &amp; Firewall</a> •
  <a href="#ersten-rustdesk-client-verbinden">Client-Einrichtung</a> •
  <a href="#referenz-der-umgebungsvariablen">Konfiguration</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="CinderDesk Webkonsole Übersicht" width="100%" />
</picture>

</div>

---

## Überblick

**CinderDesk** vereint einen drahtkompatiblen RustDesk-Signaling- und Relay-Server (`1.4.1+` / `1.5.x`) mit einer nativen Rust-HTTP/WebSocket-API, einer Enterprise-RBAC/ACL-Control-Plane sowie einer statisch eingebetteten React-19-Webkonsole samt WebCodecs-Browser-Remote-Desktop – kompiliert in **eine einzige Binärdatei ohne Laufzeitabhängigkeiten**.

### Hauptmerkmale

- **Eine Binärdatei, keine Laufzeitabhängigkeiten**: Rust-Signaling (`:21115`/`:21116`), integrierter RFC-5389-STUN (`:21116/udp`), Zero-Copy-TCP-Relay (`:21117`), HTTP/SSE/WS-API (`:21114`) und statisch eingebettete React-19-Oberfläche in einer einzigen, ca. 15 MB großen statischen Binärdatei – veröffentlicht als Multi-Arch-Images (`linux/amd64`, `linux/arm64`) auf **Docker Hub** (`cinderdesk/cinderdesk`) & **GHCR** (`ghcr.io/cinderdesk/cinderdesk`) sowie als vorgefertigte statische Binärdateien auf GitHub Releases.
- **Integrierter Browser-Remote-Desktop (WebClient)**:
  - Pluginfreier Fernzugriff direkt in Chrome/Edge 120+, Firefox 130+ und Safari 17.4+ über **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **Direktes WebRTC-DataChannel-P2P + nahtloser `/ws/relay`-Fallback**: Automatisches P2P-Hole-Punching mit RustDesk-`1.5.x`-Hosts über den integrierten STUN-Server und DTLS-Fingerprint-Pinning, automatischer Fallback auf `/ws/relay` für `1.4.x` oder symmetrische NATs, Ende-zu-Ende-verschlüsselt mit KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305) sowie ein Live-**Transport-Badge** (`WebRTC Direct` / `Relay`) + RTT/FPS/Codec-Telemetrie in der Symbolleiste.
  - **Vollständige native IME-/CJK-Eingabe & verschlüsselt gespeicherte Passwörter**: Native Browser-IME-Komposition (`compositionend` / Unicode `KeyEvent::chr`) funktioniert nahtlos auf macOS-, Windows- und Linux-Zielen; optionales **Passwort merken** pro Benutzer und Gerät, im Ruhezustand verschlüsselt mit AES-256-GCM (`master.key`).
  - Schwebende, unaufdringliche **Optionen**- und **Zwischenablage**-Popovers: Mausrad umkehren (natürliches Scrollen), Scrollgeschwindigkeit (`0.5×–2×`), Strg/Cmd tauschen, Bildqualität (`Low`/`Balanced`/`Best`), maximale FPS (`Auto`/`30`/`60`), bevorzugter Videocodec (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), Multi-Monitor-Umschalter, Remote-Cursor umschalten, beim Trennen sperren, Remote-Eingabe blockieren, Datenschutzmodus, Bildschirm aktualisieren und Remote-Bildschirm sperren.
- **10-sprachige Webkonsole & WebClient (Lazy-Loaded i18n)**:
  - Native Unterstützung für **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский und Português (Brasil)** mit automatischer Erkennung der Browsersprache und ohne Aufblähen des Initial-Bundles.
- **Enterprise-Zugriffskontrolle & Identitätsverwaltung**:
  - Drei Zulassungsmodi (`open`, `authenticated_only`, `strict_acl`), Benutzergruppen, Gerätegruppen, `ro`/`rw`/`full`-ACLs sowie persönliche und geteilte RustDesk-Adressbücher.
  - Lokale Konten mit konfigurierbaren Unicode-Passwortrichtlinien, **RFC-6238-TOTP-2FA** + Einmal-Wiederherstellungscodes sowie **OIDC Single Sign-On (PKCE S256)** mit JIT-Provisioning.
- **Echtzeit-Flottenübersicht & präzise Audit-Logs**:
  - Live-SSE-Präsenzstream, Monitor für aktive Relay-Sitzungen mit sofortiger Trennung (Kick) sowie sitzungszentrierte Verbindungs-, Datei- und Sicherheits-Audit-Logs mit serverseitig verifizierter WebClient-WebRTC- & Relay-Zuordnung, Live-Anreicherung des aktiven Transports (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), automatischem Abschluss verwaister/Zombie-Sitzungen und CSV/JSON-Export.
- **Duale Speicher-Engine & HA-Failover**:
  - Eingebettetes **SQLite** (WAL-Modus, keine externen Dienste) für Einzelknoten-Deployments oder **PostgreSQL 16+** mit Advisory-Leader-Lock für Active-Standby-Failover im Hochverfügbarkeitsbetrieb.
- **Gehärtete Kryptografie**:
  - Reines Rust mit libsodium-kompatiblem `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (null `RUSTSEC`-Advisories) sowie AEAD-`master.key`-Secret-Envelope.

---

## Dokumentation

| Anleitung | Inhalte |
|---|---|
| **[Leitfaden für Produktiv-Deployments](../guides/deployment.md)** | Docker Compose (SQLite & PostgreSQL 16), Bare-Metal-Linux + `systemd`, Kompilieren aus dem Quellcode, Firewall-Regeln sowie Caddy/Nginx-HTTPS-Reverse-Proxys. |
| **[RustDesk-Client-Einrichtung](../guides/client-setup.md)** | Einrichtung von RustDesk-Clients für Windows, macOS, Linux, iOS und Android, Abrufen des öffentlichen Schlüssels, Anmeldung und Adressbuch-Synchronisation. |
| **[Browser-WebClient-Handbuch](../guides/webclient.md)** | Browser-Kompatibilität, E2EE- & WebRTC-P2P- + `/ws/relay`-Fallback-Architektur, native IME-Eingabe, verschlüsselt gespeicherte Passwörter sowie schwebende Optionen- & Zwischenablage-Steuerelemente. |
| **[Zugriffskontrolle, OIDC SSO & Sicherheit](../guides/sso-and-security.md)** | Zulassungsmodi, RBAC/ACL-Regeln, OIDC-SSO-Callback-URLs & IdP-Beispiele (Authentik, Keycloak, Entra ID, Google), TOTP-2FA und CLI-Wiederherstellung. |
| **[Betrieb, Migration & Hochverfügbarkeit (HA)](../guides/operations-and-ha.md)** | Vollständige CLI- & Umgebungsvariablen-Referenz, Migration von `hbbs`, Backup/Wiederherstellung, PostgreSQL Active-Standby-HA und Prometheus-Metriken. |
| **[Fehlerbehebung & FAQ](../guides/troubleshooting.md)** | Diagnose von Schlüsselabweichungen, Reverse-Proxy-Cookie-/WebSocket-Fehlern, Relay- vs. Direct-P2P-Verhalten und `cinderdesk doctor`-Prüfungen. |

---

## Schnellstart

Mit dieser Schritt-für-Schritt-Anleitung gelangen Sie in weniger als 5 Minuten von einem frischen Linux-Server zu einer laufenden HTTPS-Instanz von CinderDesk mit Ihrem ersten verbundenen RustDesk-Gerät.

### Voraussetzungen

1. **DNS-Eintrag**: Lassen Sie einen Domainnamen (z. B. `rd.example.com`) auf die öffentliche IPv4-Adresse (und optional IPv6-Adresse) Ihres Servers zeigen.
2. **Firewall-Regeln**: Öffnen Sie die folgenden eingehenden Ports in der Firewall bzw. Cloud-Sicherheitsgruppe Ihres Servers:
   - `80/tcp`, `443/tcp` — TLS-Reverse-Proxy (Caddy oder Nginx) für Webkonsole, Client-API und Browser-WebClient (`HTTPS`/`WSS`).
   - `21115/tcp` — RustDesk-NAT-Test & Online-Status-Bitmap.
   - `21116/tcp` **und** `21116/udp` — RustDesk-Rendezvous-Signaling (`hbbs`) & Hole-Punching.
   - `21117/tcp` — Verschlüsseltes RustDesk-Relay (`hbbr`).
   - *(Belassen Sie `21114/tcp` an `127.0.0.1` gebunden, sodass nur Ihr lokaler TLS-Reverse-Proxy darauf zugreifen kann.)*

---

### Methode A: Docker Compose (Empfohlen — SQLite-Einzelknoten)

Offizielle Multi-Arch-Distroless-Images (`linux/amd64` + `linux/arm64`) werden sowohl auf **Docker Hub** (`cinderdesk/cinderdesk:latest`) als auch auf **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`) veröffentlicht.

#### Schritt 1: Repository klonen und `.env`-Datei erstellen

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Öffentliche Domain oder IP, die RustDesk-Clients für ID/Relay (:21116/:21117) verwenden
CINDER_PUBLIC_HOST=rd.example.com

# Öffentliche HTTPS-URL der Webkonsole (erforderlich für OIDC SSO & WebClient-Origin-Prüfungen)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Einmaliges initiales Admin-Konto (wird NUR einmal angewendet, wenn die users-Tabelle leer ist)
# Mindestens 12 Zeichen mit gemischten Zeichenklassen
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Optional: Image von GHCR statt von Docker Hub beziehen
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Schritt 2: CinderDesk herunterladen und starten

```bash
# Lädt das offizielle Multi-Arch-Image von Docker Hub herunter (fügen Sie `--build` hinzu, um lokal aus dem Quellcode zu kompilieren)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Möchten Sie PostgreSQL 16 statt SQLite verwenden?** Fügen Sie `POSTGRES_PASSWORD=<strong-db-secret>` zu `deploy/.env` hinzu und überlagern Sie die Postgres-Compose-Datei:
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **Lieber ein schneller Einzeiler ohne Klonen?** Führen Sie `docker pull cinderdesk/cinderdesk:latest` aus (siehe [guides/deployment.md](../guides/deployment.md) für den eigenständigen `docker run`-Befehl).

#### Schritt 3: Zustand prüfen und öffentlichen Serverschlüssel abrufen

```bash
# 1. Prüfen, ob CinderDesk bereit ist (sollte {"status":"ready"} zurückgeben)
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Öffentlichen Schlüssel Ihres RustDesk-Servers ausgeben (wird in die RustDesk-Clients eingefügt)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Schritt 4: Port `21114` mit HTTPS absichern (Caddy — automatisches Let's Encrypt TLS)

Produktive Anmeldungen und Browser-WebClient-Verbindungen erfordern HTTPS/WSS. Mit [Caddy](https://caddyserver.com/) genügen 5 Zeilen (siehe [deploy/Caddyfile.example](../deploy/Caddyfile.example) oder [deploy/nginx.conf.example](../deploy/nginx.conf.example) für Nginx):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Laden Sie Caddy neu und prüfen Sie HTTPS Ende-zu-Ende:

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Schritt 5: In der Webkonsole anmelden

1. Öffnen Sie `https://rd.example.com` im Browser und melden Sie sich mit `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD` an.
2. Über das Globus-Menü oben rechts können Sie die Oberflächensprache jederzeit wechseln (10 Sprachen unterstützt).
3. *(Optional)* Entfernen Sie `CINDER_BOOTSTRAP_ADMIN_PASSWORD` nach Ihrer ersten Anmeldung aus `deploy/.env`. Um jederzeit manuell Benutzer im Distroless-Container anzulegen (übergeben Sie Passwörter über `--password-stdin`, um TTY-Echo zu vermeiden):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Methode B: Einzelne Binärdatei + `systemd` (Bare-Metal-Linux)

Wenn Sie CinderDesk lieber nativ ohne Docker betreiben möchten:

#### Option B1 — Vorgefertigte Release-Binärdatei herunterladen (am schnellsten)

Laden Sie das Archiv der statischen Binärdatei (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` oder `aarch64-apple-darwin`) sowie `SHA256SUMS.txt` von [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest) herunter:

```bash
# Beispiel für Linux x86_64 (ersetzen Sie v1.1.1 durch das neueste Release-Tag)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Option B2 — Aus dem Quellcode kompilieren

**Voraussetzungen**: Stabile Rust-Toolchain, `protoc` (Protocol-Buffers-Compiler), Node.js 22+ und `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Eingebettete React-Webkonsole bauen (erforderlich vor dem Kompilieren von `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Einzelne Release-Binärdatei kompilieren
cargo build --release --locked --bin cinderdesk

# 3. Binärdatei installieren sowie Dienstbenutzer + Datenverzeichnis anlegen
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Erstellen Sie `/etc/cinderdesk/cinderdesk.env`:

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

Schlüssel initialisieren, ersten Administrator anlegen, Diagnose ausführen und `systemd` starten:

```bash
# Server-Schlüsselpaar erzeugen & öffentlichen Schlüssel ausgeben
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Initiales Admin-Konto anlegen (fragt interaktiv nach einem verdeckten Passwort)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Schlüssel, Datenbank und Ports vor dem Start validieren
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# systemd-Unit installieren & starten
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

Konfigurieren Sie anschließend Caddy oder Nginx wie in [Schritt 4](#schritt-4-port-21114-mit-https-absichern-caddy--automatisches-lets-encrypt-tls) gezeigt (oder lesen Sie [guides/deployment.md](../guides/deployment.md) für alle Details).

---

### Lokale Evaluation (nur Loopback, ohne TLS-Proxy)

Für einen schnellen lokalen Test auf dem eigenen Rechner (HTTP auf `127.0.0.1` / `localhost` erlaubt):

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Öffnen Sie anschließend `http://127.0.0.1:21114`.

---

## Ersten RustDesk-Client verbinden

Sobald CinderDesk läuft, öffnen Sie die Seite **Einrichtungsanleitung** (**Setup Guide**) in der Webkonsole (`https://rd.example.com`) – dort finden Sie alle exakten Serverparameter mit Ein-Klick-Kopierschaltflächen.

Alternativ können Sie diese vier Felder manuell unter **RustDesk → Einstellungen → Netzwerk → ID/Relay-Server** eintragen:

| RustDesk-Client-Feld | Wert |
|---|---|
| **ID-Server** | `rd.example.com` *(Standardport `21116`)* |
| **Relay-Server** | `rd.example.com` *(Standardport `21117`)* |
| **API-Server** | `https://rd.example.com` |
| **Schlüssel (Key)** | Ausgabe von `cinderdesk keygen --data-dir /data` *(oder `<data-dir>/id_ed25519.pub`)* |

Nach dem Speichern zeigt der RustDesk-Client unten **„Bereit“** (**„Ready“**) an und erscheint sofort in der **Flotten**-Ansicht Ihrer Webkonsole. Klicken Sie bei einem beliebigen Online-Gerät auf **Verbinden (Web)**, um direkt im Browser eine Ende-zu-Ende-verschlüsselte Remote-Desktop-Sitzung zu öffnen.

Informationen zu mobilen Clients, Client-Anmeldung, Adressbuch-Synchronisation und Zulassungsrichtlinien finden Sie in [guides/client-setup.md](../guides/client-setup.md).

---

## Netzwerkports & Firewall

| Port | Protokoll | Freigabe | Zweck |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) hinter Caddy/Nginx | HTTP-API, eingebettete Webkonsole, Admin-SSE (`/admin/api/events`) und Browser-WebClient-WebSockets (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Öffentlich | RustDesk-NAT-Typ-Test & Online-Status-Bitmap. |
| `21116` | TCP / UDP | Öffentlich | RustDesk-Rendezvous-Signaling (`hbbs`), Peer-Registrierung, Hole-Punching, WebRTC-ICE-Vermittlung und integrierter RFC-5389-STUN (`:21116/udp`). |
| `21117` | TCP | Öffentlich | Verschlüsseltes RustDesk-TCP-Relay (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Optionaler interner Prometheus-`/metrics`-Listener (deaktivierbar mit `CINDER_DISABLE_METRICS=true`). |

Health-Endpunkte: `GET /healthz` (Prozess-Liveness) und `GET /readyz` (Datenbank- & Laufzeitbereitschaft).

---

## Workspace-Architektur

| Crate / Verzeichnis | Zuständigkeit |
|---|---|
| `crates/cinder-proto` | Vendored Upstream-RustDesk-Protobuf-Drahtdefinitionen (`prost`), gerahmte Codecs und reine Rust-Kryptografie mit libsodium-Kompatibilität (`id_ed25519` / KeyExchange v0 & v1). |
| `crates/cinder-core` | Gemeinsame Konfiguration, Domänenmodelle, In-Memory-`RuntimeHub`-Zustandsautomat für Präsenz/Intent/Sitzungen, AEAD-Secret-Envelope (`master.key`) sowie Zulassungs- und Auth-Primitive. |
| `crates/cinder-store` | Dual-Engine-Speicherabstraktion für eingebettetes **SQLite** (WAL-Modus) und **PostgreSQL 16+** (mit Advisory-Leader-Lock für Active-Standby-Failover). |
| `crates/cinder-signal` | `:21115` NAT-Test & Online-Bitmap, `:21116` UDP/TCP-Signaling, verbindungsbezogenes Target-Identity-Pinning und WebRTC-ICE-Kandidatenvermittlung. |
| `crates/cinder-relay` | `:21117` bidirektionales Zero-Copy-TCP-Relay mit Ticket-Kontingenten, geordnetem Drain und Byte-/Audit-Abrechnung pro Sitzung. |
| `crates/cinder-api` | `:21114` RustDesk-Client-API (`/api/*`), Admin-REST- + zusammengeführte SSE-API (`/admin/api/*`), Browser-WebClient-WebSocket-Bridges (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, optionaler interner Prometheus-Endpunkt `/metrics` sowie SPA-Auslieferung via `rust-embed`. |
| `crates/cinderdesk` | CLI-Einstiegspunkt der Einzel-Binärdatei (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) und mehrstufiger Graceful-Shutdown-Orchestrator. |
| `web/` | React 19 + TypeScript + Vite SPA-Konsole & per Lazy-Loading nachgeladener WebClient, zur Kompilierzeit statisch in `cinder-api` eingebettet. |

---

## Internationalisierung (i18n)

Die Webkonsole, der Login-Ablauf und der Browser-Remote-Desktop-Client von CinderDesk unterstützen nativ **10 Sprachen**:

| Code | Sprache | README |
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

Alle nicht-englischen Sprachpakete der Oberfläche werden dynamisch per Code-Splitting aufgeteilt und bei Bedarf nachgeladen, sodass das strikte Budget von `< 150 KiB` (gzipped) für das initiale JS-Bundle eingehalten wird.

---

## Referenz der Umgebungsvariablen

| Variable | Standard | Beschreibung |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | Verzeichnis für `id_ed25519`, `master.key` und die Standard-SQLite-Datenbank. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite-Datei-URL oder PostgreSQL-Verbindungs-URI (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(nicht gesetzt)* | Öffentlicher Hostname bzw. öffentliche IP für Relay-Endpunkte (`<host>:21117`) und die Client-Einrichtungsanleitung. |
| `CINDER_PUBLIC_WEB_URL` | *(nicht gesetzt)* | Öffentliche `https://`-Basis-URL der Webkonsole (**erforderlich für OIDC-SSO-Callbacks** und WebClient-Origin-Prüfungen). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Kommagetrennte Allowlist erlaubter Relay-Endpunkte im Format `host:port`. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Erzwingt alle RustDesk-Peer-Verbindungen über den Relay-Server. |
| `CINDER_STUN_MODE` | `builtin` | Integrierter RFC-5389-STUN-Modus auf `:21116/udp`: `builtin` (Standard, ohne Drittanbieter-STUN), `disabled` oder `custom`. |
| `CINDER_ICE_SERVERS` | *(nicht gesetzt)* | Kommagetrennte benutzerdefinierte STUN/TURN-URLs (erforderlich bei `CINDER_STUN_MODE=custom`; optionales TURN-Add-on im Modus `builtin`). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Kommagetrennte Reverse-Proxy-IPs oder CIDRs, denen für die Rightmost-Untrusted-Auswertung von `X-Forwarded-For` und `X-Forwarded-Proto` vertraut wird. |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind-Adresse für native RustDesk-Ports (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind-Adresse für die HTTP/WS-API (`21114`). |
| `CINDER_MASTER_KEY` | *(automatisch erzeugte Datei)* | 32-Byte-Master-Verschlüsselungsschlüssel (Hex/Base64), der `<data-dir>/master.key` überschreibt. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Interner Prometheus-`/metrics`-Listener (mit `CINDER_DISABLE_METRICS=true` deaktivierbar; optional schützbar mit `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(nicht gesetzt)* | Einmalige Bootstrap-Admin-Zugangsdaten, die nur bei einer leeren `users`-Tabelle angewendet werden. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(nicht gesetzt)* | Kommagetrennte interne IdP-Hostnamen, die für Unternehmens-OIDC-SSO auf private/Loopback-IPs auflösen dürfen. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Notfall-Option ausschließlich für LAN/Entwicklung, um nicht-`Secure`-Admin-Refresh-Cookies über unverschlüsseltes HTTP zuzulassen (niemals im öffentlichen Internet aktivieren). |

Die vollständige Liste der CLI-Unterbefehle, Backup-/Wiederherstellungsprozeduren, `hbbs`-Migration und PostgreSQL-HA-Failover finden Sie in [guides/operations-and-ha.md](../guides/operations-and-ha.md).

---

## Entwicklung & Verifizierung

```bash
# Frontend-Typprüfung, Lint, Unit-/Komponenten-/i18n-Tests, Produktions-Build und Bundle-Budget-Prüfung
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust-Formatierung, striktes Clippy und vollständige Test-Suite (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Optional: echte PostgreSQL-16-Dual-Engine-Konformitäts-, ACL-, Signaling- & HA-Failover-Suites einbeziehen
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## Lizenz

Lizenziert unter der [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE).
