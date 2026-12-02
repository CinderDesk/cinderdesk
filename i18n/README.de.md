<div align="center">

# 🔥 CinderDesk

**Ein reiner Rust-RustDesk-Server (`hbbs` + `hbbr`) in einer einzigen Binärdatei, eine Enterprise-Control-Plane und eine eingebettete, pluginfreie Browser-Remote-Desktop-Konsole.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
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

</div>

---

## Überblick

**CinderDesk** vereint einen drahtkompatiblen RustDesk-Signaling- und Relay-Server (`1.4.1+ / 1.5.x`) mit einer nativen Rust-HTTP/WebSocket-API, einer RBAC/ACL-Control-Plane sowie einer statisch eingebetteten React-19-SPA-Konsole samt WebCodecs-Browser-Remote-Desktop – kompiliert in **eine einzige Binärdatei ohne Laufzeitabhängigkeiten**.

### Hauptmerkmale

- **Eine Binärdatei, keine Laufzeitabhängigkeiten**: Rust-Signaling (`:21115`/`:21116`), Zero-Copy-TCP-Relay (`:21117`), HTTP/SSE/WS-API (`:21114`) und statisch eingebettete React-19-Oberfläche in einer einzigen, ca. 15 MB großen statischen Binärdatei.
- **Integrierter Browser-Remote-Desktop (WebClient)**:
  - Pluginfreier Fernzugriff direkt in Chrome/Edge 120+, Firefox 130+ und Safari 17.4+ über **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - Ende-zu-Ende-verschlüsselte (E2EE) Browser-↔-Host-Sitzungen über `/ws/id` und `/ws/relay` mit RustDesk KeyExchange v0/v1.
  - Schwebende, unaufdringliche **Optionen**- und **Zwischenablage**-Popovers: Mausrad umkehren (natürliches Scrollen), Scrollgeschwindigkeit (`0.5×–2×`), Strg/Cmd tauschen, Bildqualität (`Low`/`Balanced`/`Best`), maximale FPS (`Auto`/`30`/`60`), bevorzugter Videocodec (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), Remote-Cursor umschalten, beim Trennen sperren, Remote-Eingabe blockieren, Datenschutzmodus, Bildschirm aktualisieren und Remote-Bildschirm sperren.
- **10-sprachige Webkonsole & WebClient (Lazy-Loaded i18n)**:
  - Native Unterstützung für **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский und Português (Brasil)** mit automatischer Erkennung der Browsersprache und ohne Aufblähen des Initial-Bundles.
- **Enterprise-Zugriffskontrolle & Identitätsverwaltung**:
  - Drei Zulassungsmodi (`open`, `authenticated_only`, `strict_acl`), Benutzergruppen, Gerätegruppen, `ro`/`rw`/`full`-ACLs sowie persönliche und geteilte RustDesk-Adressbücher.
  - Lokale Konten mit konfigurierbaren Unicode-Passwortrichtlinien, **RFC-6238-TOTP-2FA** + Einmal-Wiederherstellungscodes sowie **OIDC Single Sign-On (PKCE S256)** mit JIT-Provisioning.
- **Echtzeit-Flottenübersicht & einheitliche Audit-Logs**:
  - Live-SSE-Präsenzstream, Monitor für aktive Relay-Sitzungen mit sofortiger Trennung (Kick) sowie sitzungszentrierte Verbindungs-, Datei- und Sicherheits-Audit-Logs mit Transportzuordnung (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) und CSV/JSON-Export.
- **Duale Speicher-Engine & HA-Failover**:
  - Eingebettetes **SQLite** (WAL-Modus, keine externen Dienste) für Einzelknoten-Deployments oder **PostgreSQL 16+** mit Advisory-Leader-Lock für Active-Standby-Failover im Hochverfügbarkeitsbetrieb.
- **Gehärtete Kryptografie**:
  - Reines Rust mit libsodium-kompatiblem `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (null `RUSTSEC`-Advisories, null Ausnahmen) sowie AEAD-`master.key`-Secret-Envelope.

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
| `crates/cinderdesk` | CLI-Einstiegspunkt der Einzel-Binärdatei (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) und mehrstufiger Graceful-Shutdown-Orchestrator. |
| `web/` | React 19 + TypeScript + Vite SPA-Konsole & per Lazy-Loading nachgeladener WebClient, zur Kompilierzeit statisch in `cinder-api` eingebettet. |

---

## Schnellstart

### Option 1: Docker Compose (SQLite, Einzelknoten)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- Standardmäßig bindet Port `21114` an `127.0.0.1:21114` für den Betrieb hinter einem TLS-Reverse-Proxy (Caddy/Nginx).
- `CINDER_BOOTSTRAP_ADMIN_*` wird **einmalig** bei leerer `users`-Tabelle ausgeführt. Benutzer können jederzeit manuell angelegt werden:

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

### Option 3: Aus dem Quellcode bauen und starten

**Voraussetzungen**: Stabile Rust-Toolchain, `protoc` (Protocol-Buffers-Compiler), Node.js 22+ und `pnpm`.

```bash
# 1. Eingebettete Webkonsolen-Assets bauen (erforderlich vor dem Kompilieren von `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Einzelne Release-Binärdatei bauen
cargo build --release --bin cinderdesk

# 3. Vorabdiagnose ausführen und Server starten (Standard-SQLite unter ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

Für systemd-Deployments siehe [deploy/cinderdesk.service](../deploy/cinderdesk.service).

---

## Netzwerkports & Browser-WebClient (HTTPS / WSS)

| Port | Protokoll | Zweck |
|---|---|---|
| `21114` | TCP | HTTP-API, eingebettete Webkonsole, Admin-SSE (`/admin/api/events`) und Browser-WebClient-WebSockets (`/ws/id`, `/ws/relay`). Hinter einem TLS-Reverse-Proxy betreiben und `CINDER_TRUSTED_PROXIES` konfigurieren. |
| `21115` | TCP | RustDesk-NAT-Typ-Test & Online-Status-Bitmap. |
| `21116` | TCP / UDP | RustDesk-Rendezvous-Signaling (`hbbs`), Registrierung, Hole-Punching und WebRTC-ICE-Vermittlung. |
| `21117` | TCP | RustDesk-Relay (`hbbr`). |

Health-Checks: `GET /healthz` (Prozess-Liveness) und `GET /readyz` (Speicher-Bereitschaft).

### Anforderungen für Browser-WebClient & Reverse-Proxy

- **TLS-Pflicht**: Produktive Anmeldungen und WebClient-WebSocket-Upgrades erfordern HTTPS/WSS (`X-Forwarded-Proto: https` von einem Peer, der zu `CINDER_TRUSTED_PROXIES` passt, oder Loopback `127.0.0.1`/`::1` für lokale Tests).
- **Reverse-Proxy-Vorlagen**: Einsatzbereite Konfigurationen mit WebSocket-Upgrade-Headern, ungepuffertem SSE-Streaming und 1-Stunden-Idle-Timeouts sind in [deploy/nginx.conf.example](../deploy/nginx.conf.example) und [deploy/Caddyfile.example](../deploy/Caddyfile.example) enthalten.
- **Browser-Anforderungen**: Chrome/Edge 120+, Safari 17.4+ oder Firefox 130+ mit aktiviertem WebCodecs `VideoDecoder` und `OffscreenCanvas`.
- **Hinweis zum Transport**: Browser-WebClient-Sitzungen tunneln Ende-zu-Ende-verschlüsselte RustDesk-Frames über `/ws/relay`, sodass sie zuverlässig durch Unternehmens-Firewalls und mit allen RustDesk-`1.4.1+ / 1.5.x`-Hosts ohne native Browser-Socket-Einschränkungen funktionieren.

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
| `CINDER_DATA_DIR` | `./data` | Verzeichnis für `id_ed25519`, `master.key` und die Standard-SQLite-Datenbank. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite-Datei-URL oder PostgreSQL-Verbindungs-URI (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(nicht gesetzt)* | Öffentlicher Hostname bzw. öffentliche IP für Relay-Endpunkte (`<host>:21117`) und die Client-Einrichtungsanleitung. |
| `CINDER_PUBLIC_WEB_URL` | *(nicht gesetzt)* | Öffentliche `https://`-Basis-URL der Webkonsole (**erforderlich für OIDC-SSO-Callbacks** und WebClient-Origin-Prüfungen). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Kommagetrennte Allowlist erlaubter Relay-Endpunkte im Format `host:port`. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Kommagetrennte Reverse-Proxy-IPs oder CIDRs, denen für die Rightmost-Untrusted-Auswertung von `X-Forwarded-For` und `X-Forwarded-Proto` vertraut wird. |
| `CINDER_BIND_IP` | `0.0.0.0` | Bind-Adresse für native RustDesk-Ports (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Bind-Adresse für die HTTP/WS-API (`21114`). |
| `CINDER_MASTER_KEY` | *(automatisch erzeugte Datei)* | 32-Byte-Master-Verschlüsselungsschlüssel (Hex/Base64), der `<data-dir>/master.key` überschreibt. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Interner Prometheus-`/metrics`-Listener (mit `CINDER_DISABLE_METRICS=true` deaktivierbar; kombinierbar mit `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(nicht gesetzt)* | Einmalige Bootstrap-Admin-Zugangsdaten, die nur bei einer leeren `users`-Tabelle angewendet werden. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Notfall-Option ausschließlich für LAN/Entwicklung, um nicht-`Secure`-Admin-Refresh-Cookies über unverschlüsseltes HTTP zuzulassen (niemals im öffentlichen Internet aktivieren). |

---

## Betrieb, Migration & Disaster Recovery

### Bestehende `hbbs`-SQLite-Daten importieren

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Backup & Wiederherstellung (kritische Schlüssel + Datenbank)

Sichern Sie immer **sowohl** die Datenbank **als auch** das kryptografische Schlüsselmaterial in `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** – Server-Identitätsschlüsselpaar, dem die RustDesk-Clients vertrauen.
2. **`master.key`** (oder `CINDER_MASTER_KEY`) – AEAD-Envelope-Schlüssel zur Verschlüsselung gespeicherter Adressbuch-Passwörter und Secrets.
3. **Datenbank**:
   - **SQLite**: Online-Backup über `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` und Wiederherstellung über `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Integrität vor Freigabe des Datenverkehrs prüfen:

```bash
# Prüfung der SQLite-Wiederherstellung
cinderdesk doctor --data-dir /data --skip-port-checks

# Prüfung der PostgreSQL-Wiederherstellung
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL Active-Standby-Failover

Im PostgreSQL-Modus erwirbt CinderDesk beim Start einen sitzungsgebundenen Advisory-Leader-Lock (`PG_LEADER_LOCK_KEY`). Verliert der Primary seine Lock-Sitzung, leitet er innerhalb eines begrenzten Drain-Zeitfensters einen Fail-Closed-Shutdown ein, während ein Standby mit gemeinsamer `CINDER_DATABASE_URL`, `id_ed25519` und `master.key` nahtlos übernimmt.

### Upgrade von `v0.5.0` auf `v1.0.0` & Rollback

1. **Vor dem Upgrade sichern**: Erstellen Sie einen Snapshot der Datenbank zusammen mit `id_ed25519` und `master.key`.
2. **PostgreSQL-HA-Upgrade-Reihenfolge**: Stoppen oder aktualisieren Sie **zuerst** alle **Standby**-Knoten auf `v1.0.0` und aktualisieren sowie starten Sie erst danach den **Primary**-Knoten, damit die Migrationen `0005`–`0006` sauber durchlaufen.
3. **Optionale Offline-Migration der TOTP-Wiederherstellungscodes**: Führen Sie `cinderdesk migrate-recovery-codes --data-dir /data` aus (oder lassen Sie die verzögerte Migration bei der nächsten Einlösung erfolgen).
4. **Unterstütztes Rollback**: Stellen Sie das Datenbank-Backup aus dem Stand vor dem Upgrade zusammen mit `id_ed25519` und `master.key` wieder her.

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
