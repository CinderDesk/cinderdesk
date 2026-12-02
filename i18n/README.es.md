<div align="center">

# 🔥 CinderDesk

**Un servidor RustDesk (`hbbs` + `hbbr`) 100 % en Rust en un único binario, plano de control empresarial y consola integrada de escritorio remoto en el navegador sin plugins.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Licencia: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![Protocolo RustDesk](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#descripción-general)
[![Idiomas](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#internacionalización-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <strong>Español</strong> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

</div>

---

## Descripción general

**CinderDesk** combina un servidor de señalización y retransmisión (relay) compatible a nivel de protocolo con RustDesk (`1.4.1+ / 1.5.x`), una API HTTP/WebSocket nativa en Rust, un plano de control RBAC/ACL y una consola SPA en React 19 incrustada estáticamente junto con un cliente de escritorio remoto en el navegador basado en WebCodecs, todo compilado en **un único binario sin dependencias en tiempo de ejecución**.

### Características principales

- **Un único binario, cero dependencias de ejecución**: señalización en Rust (`:21115`/`:21116`), relay TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) e interfaz React 19 incrustada estáticamente en un solo binario estático de ~15 MB.
- **Escritorio remoto integrado en el navegador (WebClient)**:
  - Acceso remoto sin plugins directamente en Chrome/Edge 120+, Firefox 130+ y Safari 17.4+ mediante **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - Sesiones navegador ↔ host cifradas de extremo a extremo (E2EE) sobre `/ws/id` y `/ws/relay` con RustDesk KeyExchange v0/v1.
  - Paneles flotantes discretos de **Opciones** y **Portapapeles**: inversión de la rueda del ratón (desplazamiento natural), velocidad de desplazamiento (`0.5×–2×`), intercambio Ctrl/Cmd, calidad de imagen (`Low`/`Balanced`/`Best`), FPS máximos (`Auto`/`30`/`60`), códec de vídeo preferido (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), alternar cursor remoto, bloquear al desconectar, bloquear entrada remota, modo privacidad, actualizar pantalla y bloquear pantalla remota.
- **Consola web y WebClient en 10 idiomas (i18n con carga diferida)**:
  - Soporte nativo para **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский y Português (Brasil)** con detección automática del idioma del navegador y sin inflar el paquete inicial.
- **Control de acceso empresarial e identidad**:
  - Tres modos de admisión (`open`, `authenticated_only`, `strict_acl`), grupos de usuarios, grupos de dispositivos, ACLs `ro`/`rw`/`full` y libretas de direcciones RustDesk personales y compartidas.
  - Cuentas locales con políticas configurables de contraseñas Unicode, **2FA TOTP RFC 6238** + códigos de recuperación de un solo uso e inicio de sesión único **OIDC SSO (PKCE S256)** con aprovisionamiento JIT.
- **Flota en tiempo real y registros de auditoría unificados**:
  - Flujo de presencia SSE en directo, monitor de sesiones relay activas con desconexión instantánea (kick) y registros de auditoría centrados en la sesión (conexiones, archivos y seguridad) con atribución de transporte (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) y exportación en CSV/JSON.
- **Doble motor de almacenamiento y conmutación por error (HA)**:
  - **SQLite** integrado (modo WAL, sin servicios externos) para despliegues de un solo nodo, o **PostgreSQL 16+** con bloqueo consultivo de líder (advisory lock) para conmutación por error activo-pasivo de alta disponibilidad.
- **Criptografía reforzada**:
  - Implementación pura en Rust compatible con libsodium: `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (cero avisos `RUSTSEC`, cero excepciones) y sobre criptográfico AEAD `master.key` para secretos.

---

## Arquitectura del workspace

| Crate / Directorio | Responsabilidad |
|---|---|
| `crates/cinder-proto` | Definiciones protobuf originales de RustDesk incorporadas (`prost`), códecs con tramado y criptografía pura en Rust compatible con libsodium (`id_ed25519` / KeyExchange v0 y v1). |
| `crates/cinder-core` | Configuración compartida, modelos de dominio, máquina de estados en memoria `RuntimeHub` (presencia/intenciones/sesiones), sobre AEAD de secretos (`master.key`) y primitivas de admisión/autenticación. |
| `crates/cinder-store` | Abstracción de almacenamiento de doble motor con soporte para **SQLite** integrado (modo WAL) y **PostgreSQL 16+** (con bloqueo consultivo de líder para failover activo-pasivo). |
| `crates/cinder-signal` | `:21115` prueba NAT y mapa de bits en línea, `:21116` señalización UDP/TCP, fijación (pinning) de identidad de destino por conexión y mediación de candidatos ICE de WebRTC. |
| `crates/cinder-relay` | `:21117` relay TCP bidireccional zero-copy con cuotas de tickets, drenado ordenado y contabilidad de bytes/auditoría por sesión. |
| `crates/cinder-api` | `:21114` API de cliente RustDesk (`/api/*`), API REST de administración + SSE agrupado (`/admin/api/*`), puentes WebSocket del WebClient (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, endpoint interno opcional de Prometheus `/metrics` y entrega de la SPA mediante `rust-embed`. |
| `crates/cinderdesk` | Punto de entrada CLI del binario único (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) y orquestador de apagado ordenado por fases. |
| `web/` | Consola SPA en React 19 + TypeScript + Vite y WebClient de carga diferida, incrustados estáticamente en `cinder-api` en tiempo de compilación. |

---

## Inicio rápido

### Opción 1: Docker Compose (SQLite, nodo único)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- Por defecto, el puerto `21114` escucha en `127.0.0.1:21114` para colocarse detrás de un proxy inverso TLS (Caddy/Nginx).
- `CINDER_BOOTSTRAP_ADMIN_*` se ejecuta **una sola vez** cuando la tabla `users` está vacía. Para crear usuarios manualmente en cualquier momento:

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Opción 2: Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### Opción 3: Compilar y ejecutar desde el código fuente

**Requisitos previos**: toolchain estable de Rust, `protoc` (compilador de Protocol Buffers), Node.js 22+ y `pnpm`.

```bash
# 1. Compilar los recursos de la consola web incrustada (necesario antes de compilar `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compilar el binario único de producción
cargo build --release --bin cinderdesk

# 3. Ejecutar el diagnóstico previo e iniciar el servidor (SQLite por defecto en ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

Para despliegues con systemd, consulta [deploy/cinderdesk.service](../deploy/cinderdesk.service).

---

## Puertos de red y WebClient en el navegador (HTTPS / WSS)

| Puerto | Protocolo | Propósito |
|---|---|---|
| `21114` | TCP | API HTTP, consola web integrada, SSE de administración (`/admin/api/events`) y WebSockets del WebClient (`/ws/id`, `/ws/relay`). Colócalo detrás de un proxy inverso TLS y configura `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | Prueba de tipo NAT de RustDesk y mapa de bits de estado en línea. |
| `21116` | TCP / UDP | Señalización de encuentro RustDesk (`hbbs`), registro, hole-punching y mediación ICE de WebRTC. |
| `21117` | TCP | Relay de RustDesk (`hbbr`). |

Comprobaciones de estado: `GET /healthz` (actividad del proceso) y `GET /readyz` (disponibilidad del almacenamiento).

### Requisitos del WebClient y del proxy inverso

- **Requisito TLS**: los inicios de sesión en producción y las actualizaciones WebSocket del WebClient exigen HTTPS/WSS (`X-Forwarded-Proto: https` desde un peer que coincida con `CINDER_TRUSTED_PROXIES`, o loopback `127.0.0.1`/`::1` para evaluación local).
- **Plantillas de proxy inverso**: en [deploy/nginx.conf.example](../deploy/nginx.conf.example) y [deploy/Caddyfile.example](../deploy/Caddyfile.example) se incluyen configuraciones listas para usar con cabeceras WebSocket Upgrade, streaming SSE sin búfer y tiempos de espera de inactividad de 1 hora.
- **Requisitos del navegador**: Chrome/Edge 120+, Safari 17.4+ o Firefox 130+ con WebCodecs `VideoDecoder` y `OffscreenCanvas` habilitados.
- **Nota sobre el transporte**: las sesiones del WebClient tunelizan tramas RustDesk cifradas de extremo a extremo sobre `/ws/relay`, por lo que funcionan de forma fiable a través de cortafuegos corporativos y con todos los hosts RustDesk `1.4.1+ / 1.5.x` sin las restricciones nativas de sockets del navegador.

---

## Internacionalización (i18n)

La consola web, el flujo de inicio de sesión y el cliente de escritorio remoto en el navegador de CinderDesk admiten de forma nativa **10 idiomas**:

| Código | Idioma | README |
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

Todos los paquetes de idioma distintos del inglés se dividen dinámicamente (code-splitting) y se cargan bajo demanda, manteniendo un estricto presupuesto de `< 150 KiB` (gzip) para el bundle JS inicial.

---

## Referencia de variables de entorno

| Variable | Valor por defecto | Descripción |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | Directorio que almacena `id_ed25519`, `master.key` y la base de datos SQLite por defecto. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL del archivo SQLite o URI de conexión PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(sin definir)* | Nombre de host o IP pública anunciada para los endpoints relay (`<host>:21117`) y la guía de configuración del cliente. |
| `CINDER_PUBLIC_WEB_URL` | *(sin definir)* | URL base pública `https://` de la consola web (**obligatoria para callbacks SSO OIDC** y comprobaciones de origen del WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Lista separada por comas de endpoints relay `host:port` permitidos. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | IPs o rangos CIDR de proxies inversos de confianza separados por comas para evaluar `X-Forwarded-For` (rightmost-untrusted) y `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Dirección de escucha para los puertos nativos de RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Dirección de escucha para la API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(archivo autogenerado)* | Clave maestra de cifrado de 32 bytes (hex/base64) que sobrescribe `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Listener interno de Prometheus `/metrics` (usa `CINDER_DISABLE_METRICS=true` para deshabilitarlo; combínalo con `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(sin definir)* | Credenciales iniciales de administrador aplicadas una única vez cuando la tabla `users` está vacía. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Opción de emergencia solo para LAN/desarrollo que permite cookies de actualización de administrador sin marca `Secure` sobre HTTP sin cifrar (nunca activar en Internet público). |

---

## Operaciones, migración y recuperación ante desastres

### Importar datos SQLite existentes de `hbbs`

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Copias de seguridad y restauración (claves críticas + base de datos)

Haz siempre copia de seguridad de **ambos**: la base de datos **y** el material criptográfico dentro de `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** — par de claves de identidad del servidor en el que confían los clientes RustDesk.
2. **`master.key`** (o `CINDER_MASTER_KEY`) — clave de sobre AEAD que cifra las contraseñas de las libretas de direcciones y los secretos almacenados.
3. **Base de datos**:
   - **SQLite**: copia en caliente mediante `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` y restauración mediante `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Verifica la integridad antes de abrir el tráfico:

```bash
# Comprobación tras restaurar SQLite
cinderdesk doctor --data-dir /data --skip-port-checks

# Comprobación tras restaurar PostgreSQL
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### Conmutación por error activo-pasivo en PostgreSQL

En modo PostgreSQL, CinderDesk adquiere al arrancar un bloqueo consultivo de líder vinculado a la sesión (`PG_LEADER_LOCK_KEY`). Si el nodo primario pierde su sesión de bloqueo, entra en un apagado fail-closed dentro de un margen acotado de drenado mientras un nodo en espera (standby) que comparte `CINDER_DATABASE_URL`, `id_ed25519` y `master.key` asume el control sin interrupciones.

### Actualización de `v0.5.0` a `v1.0.0` y reversión (rollback)

1. **Haz copia de seguridad antes de actualizar**: guarda una instantánea de la base de datos junto con `id_ed25519` y `master.key`.
2. **Orden de actualización en HA con PostgreSQL**: detén o actualiza **primero** todos los nodos **standby** a `v1.0.0` y después actualiza e inicia el nodo **primario** para que las migraciones `0005`–`0006` se ejecuten limpiamente.
3. **Migración opcional sin conexión de códigos de recuperación TOTP**: ejecuta `cinderdesk migrate-recovery-codes --data-dir /data` (o permite la migración diferida en el próximo canje).
4. **Reversión soportada**: restaura la copia de seguridad de la base de datos previa a la actualización junto con `id_ed25519` y `master.key`.

---

## Desarrollo y verificación

```bash
# Comprobación de tipos frontend, lint, pruebas unitarias/componentes/i18n, build de producción y control de presupuesto de bundle
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Formato de Rust, clippy estricto y suite completa de pruebas (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Opcional: incluir suites reales de PostgreSQL 16 (conformidad de doble motor, ACL, señalización y failover HA)
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## Licencia

Distribuido bajo la licencia [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE).
