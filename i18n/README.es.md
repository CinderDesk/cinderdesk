<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**Un servidor RustDesk (`hbbs` + `hbbr`) 100 % en Rust en un único binario, plano de control empresarial y consola integrada de escritorio remoto en el navegador sin plugins.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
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

<p>
  <a href="#inicio-rápido">Inicio rápido</a> •
  <a href="#documentación">Documentación</a> •
  <a href="#puertos-de-red-y-cortafuegos">Puertos y cortafuegos</a> •
  <a href="#conectar-tu-primer-cliente-rustdesk">Configuración del cliente</a> •
  <a href="#referencia-de-variables-de-entorno">Configuración</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="Resumen de la consola Web CinderDesk" width="100%" />
</picture>

</div>

---

## Descripción general

**CinderDesk** combina un servidor de señalización y retransmisión (relay) compatible a nivel de protocolo con RustDesk (`1.4.1+` / `1.5.x`), una API HTTP/WebSocket nativa en Rust, un plano de control empresarial RBAC/ACL y una consola web en React 19 incrustada estáticamente junto con un cliente de escritorio remoto en el navegador basado en WebCodecs, todo compilado en **un único binario sin dependencias en tiempo de ejecución**.

### Características principales

- **Un único binario, cero dependencias de ejecución**: señalización en Rust (`:21115`/`:21116`), STUN RFC 5389 integrado (`:21116/udp`), relay TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) e interfaz React 19 incrustada estáticamente en un solo binario estático de ~15 MB, publicado como imágenes multiarquitectura (`linux/amd64`, `linux/arm64`) en **Docker Hub** (`cinderdesk/cinderdesk`) y **GHCR** (`ghcr.io/cinderdesk/cinderdesk`), además de binarios estáticos precompilados en GitHub Releases.
- **Escritorio remoto integrado en el navegador (WebClient)**:
  - Acceso remoto sin plugins directamente en Chrome/Edge 120+, Firefox 130+ y Safari 17.4+ mediante **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **P2P directo por WebRTC DataChannel + respaldo transparente a `/ws/relay`**: hole-punching P2P automático con hosts RustDesk `1.5.x` mediante el servidor STUN integrado y fijación de huella DTLS, respaldo automático a `/ws/relay` para `1.4.x` o NAT simétricos, cifrado de extremo a extremo con KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305) e **insignia de transporte** en vivo (`WebRTC Direct` / `Relay`) + telemetría de RTT/FPS/códec en la barra de herramientas.
  - **Entrada nativa completa IME / CJK y contraseñas guardadas cifradas**: la composición IME nativa del navegador (`compositionend` / Unicode `KeyEvent::chr`) funciona de forma fluida en destinos macOS, Windows y Linux; opción **Recordar contraseña** por usuario y por dispositivo, cifrada en reposo con AES-256-GCM (`master.key`).
  - Paneles flotantes discretos de **Opciones** y **Portapapeles**: inversión de la rueda del ratón (desplazamiento natural), velocidad de desplazamiento (`0.5×–2×`), intercambio Ctrl/Cmd, calidad de imagen (`Low`/`Balanced`/`Best`), FPS máximos (`Auto`/`30`/`60`), códec de vídeo preferido (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), selector multimonitor, alternar cursor remoto, bloquear al desconectar, bloquear entrada remota, modo privacidad, actualizar pantalla y bloquear pantalla remota.
- **Consola web y WebClient en 10 idiomas (i18n con carga diferida)**:
  - Soporte nativo para **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский y Português (Brasil)** con detección automática del idioma del navegador y sin inflar el paquete inicial.
- **Control de acceso empresarial e identidad**:
  - Tres modos de admisión (`open`, `authenticated_only`, `strict_acl`), grupos de usuarios, grupos de dispositivos, ACLs `ro`/`rw`/`full` y libretas de direcciones RustDesk personales y compartidas.
  - Cuentas locales con políticas configurables de contraseñas Unicode, **2FA TOTP RFC 6238** + códigos de recuperación de un solo uso e inicio de sesión único **OIDC SSO (PKCE S256)** con aprovisionamiento JIT.
- **Flota en tiempo real y registros de auditoría precisos**:
  - Flujo de presencia SSE en directo, monitor de sesiones relay activas con desconexión instantánea (kick) y registros de auditoría centrados en la sesión (conexiones, archivos y seguridad) con atribución WebRTC y Relay del WebClient verificada por el servidor, enriquecimiento en tiempo real del transporte activo (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), cierre automático de sesiones inactivas/zombis y exportación en CSV/JSON.
- **Doble motor de almacenamiento y conmutación por error (HA)**:
  - **SQLite** integrado (modo WAL, sin servicios externos) para despliegues de un solo nodo, o **PostgreSQL 16+** con bloqueo consultivo de líder (advisory lock) para conmutación por error activo-pasivo de alta disponibilidad.
- **Criptografía reforzada**:
  - Implementación pura en Rust compatible con libsodium: `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (cero avisos `RUSTSEC`) y sobre criptográfico AEAD `master.key` para secretos.

---

## Documentación

| Guía | Qué aprenderás |
|---|---|
| **[Guía de despliegue en producción](../guides/deployment.md)** | Docker Compose (SQLite y PostgreSQL 16), Linux bare-metal + `systemd`, compilación desde el código fuente, reglas de cortafuegos y proxies inversos HTTPS con Caddy/Nginx. |
| **[Guía de configuración del cliente RustDesk](../guides/client-setup.md)** | Configurar clientes RustDesk en Windows, macOS, Linux, iOS y Android, obtener tu clave pública, iniciar sesión y sincronizar libretas de direcciones. |
| **[Guía del WebClient en el navegador](../guides/webclient.md)** | Compatibilidad de navegadores, arquitectura E2EE y WebRTC P2P + respaldo `/ws/relay`, entrada IME nativa, contraseñas guardadas cifradas y controles flotantes de Opciones y Portapapeles. |
| **[Control de acceso, OIDC SSO y seguridad](../guides/sso-and-security.md)** | Modos de admisión, reglas RBAC/ACL, URLs de callback OIDC SSO y ejemplos de IdP (Authentik, Keycloak, Entra ID, Google), 2FA TOTP y recuperación mediante CLI. |
| **[Operaciones, migración y alta disponibilidad (HA)](../guides/operations-and-ha.md)** | Referencia completa de CLI y variables de entorno, migración desde `hbbs`, copias de seguridad/restauración, HA activo-pasivo en PostgreSQL y métricas de Prometheus. |
| **[Solución de problemas y preguntas frecuentes](../guides/troubleshooting.md)** | Diagnosticar discrepancias de claves, errores de cookies/WebSocket en proxies inversos, comportamiento relay frente a P2P directo y diagnósticos con `cinderdesk doctor`. |

---

## Inicio rápido

Sigue esta guía paso a paso para pasar de un servidor Linux nuevo a una instancia HTTPS de CinderDesk en funcionamiento con tu primer dispositivo RustDesk conectado en menos de 5 minutos.

### Antes de empezar

1. **Registro DNS**: apunta un nombre de dominio (por ejemplo, `rd.example.com`) a la dirección IPv4 pública (y opcionalmente IPv6) de tu servidor.
2. **Reglas de cortafuegos**: abre los siguientes puertos entrantes en el cortafuegos o grupo de seguridad en la nube de tu servidor:
   - `80/tcp`, `443/tcp` — proxy inverso TLS (Caddy o Nginx) para la consola web, la API de cliente y el WebClient en el navegador (`HTTPS`/`WSS`).
   - `21115/tcp` — prueba NAT de RustDesk y mapa de bits de estado en línea.
   - `21116/tcp` **y** `21116/udp` — señalización de encuentro RustDesk (`hbbs`) y hole-punching.
   - `21117/tcp` — relay cifrado de RustDesk (`hbbr`).
   - *(Mantén `21114/tcp` enlazado a `127.0.0.1` para que solo tu proxy inverso TLS local pueda acceder a él.)*

---

### Método A: Docker Compose (Recomendado — nodo único con SQLite)

Se publican imágenes distroless oficiales multiarquitectura (`linux/amd64` + `linux/arm64`) tanto en **Docker Hub** (`cinderdesk/cinderdesk:latest`) como en **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`).

#### Paso 1: Clona el repositorio y crea tu archivo `.env`

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Dominio o IP pública que utilizan los clientes RustDesk para ID/Relay (:21116/:21117)
CINDER_PUBLIC_HOST=rd.example.com

# URL HTTPS pública de la consola web (obligatoria para OIDC SSO y comprobaciones Origin del WebClient)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Cuenta de administrador inicial de un solo uso (se aplica SOLO una vez cuando la tabla users está vacía)
# Debe tener al menos 12 caracteres con distintas clases de caracteres
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Opcional: descargar la imagen desde GHCR en lugar de Docker Hub
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Paso 2: Descarga e inicia CinderDesk

```bash
# Descarga la imagen oficial multiarquitectura desde Docker Hub (añade `--build` para compilar localmente desde el código fuente)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **¿Prefieres PostgreSQL 16 en lugar de SQLite?** Añade `POSTGRES_PASSWORD=<strong-db-secret>` a `deploy/.env` y superpón el archivo Compose de Postgres:
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **¿Prefieres un comando rápido sin clonar el repositorio?** Ejecuta `docker pull cinderdesk/cinderdesk:latest` (consulta [guides/deployment.md](../guides/deployment.md) para ver el comando independiente `docker run`).

#### Paso 3: Comprueba el estado y obtén la clave pública del servidor

```bash
# 1. Confirmar que CinderDesk está listo (debería devolver {"status":"ready"})
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Mostrar la clave pública de tu servidor RustDesk (la pegarás en los clientes RustDesk)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Paso 4: Proteger el puerto `21114` con HTTPS (Caddy — TLS automático con Let's Encrypt)

Los inicios de sesión en producción y las conexiones del WebClient en el navegador requieren HTTPS/WSS. Con [Caddy](https://caddyserver.com/) solo hacen falta 5 líneas (consulta [deploy/Caddyfile.example](../deploy/Caddyfile.example) o [deploy/nginx.conf.example](../deploy/nginx.conf.example) para Nginx):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Recarga Caddy y verifica HTTPS de extremo a extremo:

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Paso 5: Inicia sesión en la consola web

1. Abre `https://rd.example.com` en tu navegador e inicia sesión con `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`.
2. Cambia el idioma de la interfaz en cualquier momento desde el menú del globo en la esquina superior derecha (10 idiomas disponibles).
3. *(Opcional)* Elimina `CINDER_BOOTSTRAP_ADMIN_PASSWORD` de `deploy/.env` después de tu primer inicio de sesión. Para crear usuarios manualmente en cualquier momento dentro del contenedor distroless (pasa las contraseñas mediante `--password-stdin` para evitar el eco en TTY):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Método B: Binario único + `systemd` (Linux bare-metal)

Si prefieres ejecutar CinderDesk de forma nativa sin Docker:

#### Opción B1 — Descargar un binario precompilado (más rápido)

Descarga el paquete comprimido del binario estático (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` o `aarch64-apple-darwin`) y `SHA256SUMS.txt` desde [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest):

```bash
# Ejemplo para Linux x86_64 (sustituye v1.1.1 por la última etiqueta de versión)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Opción B2 — Compilar desde el código fuente

**Requisitos previos**: toolchain estable de Rust, `protoc` (compilador de Protocol Buffers), Node.js 22+ y `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Compilar la consola web en React incrustada (necesario antes de compilar `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compilar el binario único de producción
cargo build --release --locked --bin cinderdesk

# 3. Instalar el binario y crear el usuario de servicio y el directorio de datos
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Crea `/etc/cinderdesk/cinderdesk.env`:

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

Inicializa las claves, crea tu primer administrador, ejecuta el diagnóstico e inicia `systemd`:

```bash
# Generar el par de claves del servidor y mostrar la clave pública
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Crear la cuenta de administrador inicial (solicita la contraseña oculta de forma interactiva)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Validar claves, base de datos y puertos antes de iniciar
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Instalar e iniciar la unidad de systemd
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

A continuación, configura Caddy o Nginx tal como se muestra en el [Paso 4](#paso-4-proteger-el-puerto-21114-con-https-caddy--tls-automático-con-lets-encrypt) (o consulta [guides/deployment.md](../guides/deployment.md) para ver todos los detalles).

---

### Evaluación local (solo loopback, sin proxy TLS)

Para una prueba rápida en tu propia máquina (HTTP permitido en `127.0.0.1` / `localhost`):

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Después abre `http://127.0.0.1:21114`.

---

## Conectar tu primer cliente RustDesk

Una vez que CinderDesk esté en ejecución, abre la página **Guía de configuración** (**Setup Guide**) en la consola web (`https://rd.example.com`): muestra todos los parámetros exactos de tu servidor con botones de copia en un solo clic.

Como alternativa, introduce manualmente estos cuatro campos en **RustDesk → Configuración → Red → Servidor ID/Relay**:

| Campo del cliente RustDesk | Valor |
|---|---|
| **Servidor ID** | `rd.example.com` *(usa el puerto `21116` por defecto)* |
| **Servidor Relay** | `rd.example.com` *(usa el puerto `21117` por defecto)* |
| **Servidor API** | `https://rd.example.com` |
| **Clave (Key)** | Salida de `cinderdesk keygen --data-dir /data` *(o `<data-dir>/id_ed25519.pub`)* |

Tras guardar, el cliente RustDesk mostrará **«Listo»** (**«Ready»**) en la parte inferior y aparecerá inmediatamente en la vista **Flota** de tu consola web. Haz clic en **Conectar (Web)** sobre cualquier dispositivo en línea para abrir una sesión de escritorio remoto cifrada de extremo a extremo directamente en tu navegador.

Para clientes móviles, inicio de sesión en el cliente, sincronización de libretas de direcciones y políticas de admisión, consulta [guides/client-setup.md](../guides/client-setup.md).

---

## Puertos de red y cortafuegos

| Puerto | Protocolo | Exposición | Propósito |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) detrás de Caddy/Nginx | API HTTP, consola web integrada, SSE de administración (`/admin/api/events`) y WebSockets del WebClient en el navegador (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Público | Prueba de tipo NAT de RustDesk y mapa de bits de estado en línea. |
| `21116` | TCP / UDP | Público | Señalización de encuentro RustDesk (`hbbs`), registro de peers, hole-punching, mediación ICE de WebRTC y STUN RFC 5389 integrado (`:21116/udp`). |
| `21117` | TCP | Público | Relay TCP cifrado de RustDesk (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Listener interno opcional de Prometheus `/metrics` (desactívalo con `CINDER_DISABLE_METRICS=true`). |

Endpoints de estado: `GET /healthz` (actividad del proceso) y `GET /readyz` (disponibilidad de la base de datos y del runtime).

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
| `crates/cinderdesk` | Punto de entrada CLI del binario único (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) y orquestador de apagado ordenado por fases. |
| `web/` | Consola SPA en React 19 + TypeScript + Vite y WebClient de carga diferida, incrustados estáticamente en `cinder-api` en tiempo de compilación. |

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
| `CINDER_DATA_DIR` | `.` | Directorio que almacena `id_ed25519`, `master.key` y la base de datos SQLite por defecto. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL del archivo SQLite o URI de conexión PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(sin definir)* | Nombre de host o IP pública anunciada para los endpoints relay (`<host>:21117`) y la guía de configuración del cliente. |
| `CINDER_PUBLIC_WEB_URL` | *(sin definir)* | URL base pública `https://` de la consola web (**obligatoria para callbacks SSO OIDC** y comprobaciones de origen del WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Lista separada por comas de endpoints relay `host:port` permitidos. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Fuerza todas las conexiones entre peers de RustDesk a través del servidor relay. |
| `CINDER_STUN_MODE` | `builtin` | Modo STUN RFC 5389 integrado en `:21116/udp`: `builtin` (predeterminado, cero STUN de terceros), `disabled` o `custom`. |
| `CINDER_ICE_SERVERS` | *(sin definir)* | URLs STUN/TURN personalizadas separadas por comas (obligatorio con `CINDER_STUN_MODE=custom`; complemento TURN opcional en modo `builtin`). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | IPs o rangos CIDR de proxies inversos de confianza separados por comas para evaluar `X-Forwarded-For` (rightmost-untrusted) y `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Dirección de escucha para los puertos nativos de RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Dirección de escucha para la API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(archivo autogenerado)* | Clave maestra de cifrado de 32 bytes (hex/base64) que sobrescribe `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Listener interno de Prometheus `/metrics` (desactívalo con `CINDER_DISABLE_METRICS=true`; opcionalmente protégelo con `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(sin definir)* | Credenciales iniciales de administrador aplicadas una única vez cuando la tabla `users` está vacía. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(sin definir)* | Nombres de host de IdP internos separados por comas autorizados a resolverse a IPs privadas o loopback para OIDC SSO corporativo. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Opción de emergencia solo para LAN/desarrollo que permite cookies de actualización de administrador sin marca `Secure` sobre HTTP sin cifrar (nunca activar en Internet público). |

Para consultar la lista completa de subcomandos CLI, los procedimientos de copia de seguridad/restauración, la migración desde `hbbs` y la conmutación por error HA en PostgreSQL, consulta [guides/operations-and-ha.md](../guides/operations-and-ha.md).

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
