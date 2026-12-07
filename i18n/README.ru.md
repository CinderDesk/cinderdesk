<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**Сервер RustDesk (`hbbs` + `hbbr`) на чистом Rust в одном исполняемом файле, корпоративная панель управления и встроенный браузерный клиент удалённого рабочего стола без плагинов.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#обзор)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#интернационализация-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <strong>Русский</strong> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

<p>
  <a href="#быстрый-старт">Быстрый старт</a> •
  <a href="#документация">Документация</a> •
  <a href="#сетевые-порты-и-межсетевой-экран">Порты и фаервол</a> •
  <a href="#подключение-первого-клиента-rustdesk">Настройка клиента</a> •
  <a href="#справочник-переменных-окружения">Конфигурация</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="Обзор веб-консоли CinderDesk" width="100%" />
</picture>

</div>

---

## Обзор

**CinderDesk** объединяет совместимый на уровне протокола сервер сигналинга и ретрансляции RustDesk (`1.4.1+` / `1.5.x`), нативный HTTP/WebSocket API на Rust, корпоративную панель управления с RBAC/ACL, а также статически встроенную веб-консоль на React 19 и браузерный клиент удалённого рабочего стола на базе WebCodecs — всё это скомпилировано в **один исполняемый файл без каких-либо зависимостей времени выполнения**.

### Ключевые возможности

- **Один бинарный файл без runtime-зависимостей**: сигналинг на Rust (`:21115`/`:21116`), встроенный STUN RFC 5389 (`:21116/udp`), zero-copy TCP-ретранслятор (`:21117`), HTTP/SSE/WS API (`:21114`) и статически встроенный интерфейс React 19 в одном статическом бинарном файле размером около 15 МБ — публикуется в виде мультиархитектурных образов (`linux/amd64`, `linux/arm64`) на **Docker Hub** (`cinderdesk/cinderdesk`) и **GHCR** (`ghcr.io/cinderdesk/cinderdesk`), а также как готовые статические бинарные файлы в GitHub Releases.
- **Встроенный браузерный клиент удалённого рабочего стола (WebClient)**:
  - Удалённый рабочий стол без плагинов прямо в Chrome/Edge 120+, Firefox 130+ и Safari 17.4+ на базе **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **Прямой WebRTC DataChannel P2P + бесшовный откат на `/ws/relay`**: автоматический P2P hole-punching с хостами RustDesk `1.5.x` с использованием встроенного STUN-сервера и привязки отпечатка DTLS (DTLS fingerprint pinning), автоматический откат на `/ws/relay` для хостов `1.4.x` или симметричных NAT, сквозное шифрование (E2EE) с KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305), а также живой **индикатор транспорта** (`WebRTC Direct` / `Relay`) и телеметрия RTT/FPS/кодека на панели инструментов.
  - **Полноценный нативный ввод IME / CJK и шифрованное сохранение паролей**: нативный ввод IME в браузере (`compositionend` / Unicode `KeyEvent::chr`) безупречно работает на целевых системах macOS, Windows и Linux; опциональная функция **Запомнить пароль** для каждого пользователя и устройства с шифрованием при хранении через AES-256-GCM (`master.key`).
  - Компактные всплывающие панели **Параметры** и **Буфер обмена**: инверсия колеса мыши (естественная прокрутка), скорость прокрутки (`0.5×–2×`), перестановка Ctrl/Cmd, качество изображения (`Low`/`Balanced`/`Best`), максимальный FPS (`Auto`/`30`/`60`), предпочтительный видеокодек (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), переключение между мониторами, отображение удалённого курсора, блокировка при отключении, блокировка удалённого ввода, режим приватности, обновление экрана и блокировка удалённого экрана.
- **Веб-консоль и WebClient на 10 языках (ленивая загрузка i18n)**:
  - Нативная поддержка **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский и Português (Brasil)** с автоматическим определением локали браузера и без раздувания начального бандла.
- **Корпоративный контроль доступа и аутентификация**:
  - Три режима допуска (`open`, `authenticated_only`, `strict_acl`), группы пользователей и устройств, списки контроля доступа (ACL) `ro`/`rw`/`full`, а также личные и общие адресные книги RustDesk.
  - Локальные учётные записи с настраиваемыми политиками Unicode-паролей, **RFC 6238 TOTP 2FA** + одноразовые коды восстановления и **OIDC Single Sign-On (PKCE S256)** с JIT-провизионированием.
- **Мониторинг парка устройств в реальном времени и точный журнал аудита**:
  - Живой SSE-поток статусов онлайн, монитор активных relay-сессий с мгновенным отключением и ориентированный на сессии журнал аудита подключений, передачи файлов и событий безопасности с подтверждённой сервером атрибуцией WebRTC и Relay для WebClient, обогащением данных об активном транспорте в реальном времени (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), автоматическим закрытием зависших/зомби-сессий и экспортом в CSV/JSON.
- **Два движка хранения и отказоустойчивость (HA)**:
  - Встроенный **SQLite** (режим WAL, без внешних сервисов) для одноузловых развёртываний или **PostgreSQL 16+** с рекомендательной блокировкой лидера для отказоустойчивого переключения Active-Standby.
- **Усиленная криптография**:
  - Совместимые с libsodium реализации на чистом Rust: `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (ноль уязвимостей `RUSTSEC`) и AEAD-конверт секретов `master.key`.

---

## Документация

| Руководство | Что вы узнаете |
|---|---|
| **[Руководство по развёртыванию в продакшене](../guides/deployment.md)** | Docker Compose (SQLite и PostgreSQL 16), bare-metal Linux + `systemd`, сборка из исходников, правила межсетевого экрана и обратные HTTPS-прокси Caddy/Nginx. |
| **[Настройка клиентов RustDesk](../guides/client-setup.md)** | Настройка клиентов RustDesk для Windows, macOS, Linux, iOS и Android, получение публичного ключа сервера, вход и синхронизация адресных книг. |
| **[Руководство по браузерному WebClient](../guides/webclient.md)** | Совместимость браузеров, архитектура E2EE и WebRTC P2P + откат на `/ws/relay`, нативный ввод IME, шифрованное сохранение паролей и всплывающие панели «Параметры» и «Буфер обмена». |
| **[Контроль доступа, OIDC SSO и безопасность](../guides/sso-and-security.md)** | Режимы допуска, правила RBAC/ACL, URL-адреса обратного вызова OIDC SSO и примеры IdP (Authentik, Keycloak, Entra ID, Google), TOTP 2FA и восстановление через CLI. |
| **[Эксплуатация, миграция и HA](../guides/operations-and-ha.md)** | Полный справочник CLI и переменных окружения, миграция с `hbbs`, резервное копирование/восстановление, отказоустойчивость PostgreSQL Active-Standby и метрики Prometheus. |
| **[Устранение неполадок и FAQ](../guides/troubleshooting.md)** | Диагностика несовпадения ключей, ошибок cookie/WebSocket за обратным прокси, поведения relay vs. прямого P2P и диагностика с помощью `cinderdesk doctor`. |

---

## Быстрый старт

Следуйте этому пошаговому руководству, чтобы менее чем за 5 минут развернуть на чистом Linux-сервере работающий HTTPS-экземпляр CinderDesk и подключить первое устройство RustDesk.

### Перед началом работы

1. **DNS-запись**: направьте доменное имя (например, `rd.example.com`) на публичный IPv4-адрес (и при необходимости IPv6) вашего сервера.
2. **Правила межсетевого экрана**: откройте следующие входящие порты на сервере или в группе безопасности облачного провайдера:
   - `80/tcp`, `443/tcp` — обратный TLS-прокси (Caddy или Nginx) для веб-консоли, клиентского API и браузерного WebClient (`HTTPS`/`WSS`).
   - `21115/tcp` — тест NAT RustDesk и битовая карта онлайн-статусов.
   - `21116/tcp` **и** `21116/udp` — рандеву-сигналинг RustDesk (`hbbs`) и NAT hole-punching.
   - `21117/tcp` — шифрованный ретранслятор RustDesk (`hbbr`).
   - *(Оставьте `21114/tcp` привязанным к `127.0.0.1`, чтобы доступ к нему имел только локальный обратный TLS-прокси.)*

---

### Способ A: Docker Compose (рекомендуется — один узел с SQLite)

Официальные мультиархитектурные (`linux/amd64` + `linux/arm64`) distroless-образы публикуются как на **Docker Hub** (`cinderdesk/cinderdesk:latest`), так и на **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`).

#### Шаг 1. Клонируйте репозиторий и создайте файл `.env`

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Публичный домен или IP, который клиенты RustDesk используют для ID/Relay (:21116/:21117)
CINDER_PUBLIC_HOST=rd.example.com

# Публичный HTTPS URL веб-консоли (обязателен для OIDC SSO и проверок Origin в WebClient)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Одноразовая начальная учётная запись администратора (применяется ТОЛЬКО один раз при пустой таблице users)
# Не менее 12 символов с разными классами символов
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Опционально: загрузить образ из GHCR вместо Docker Hub
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Шаг 2. Загрузите образ и запустите CinderDesk

```bash
# Загружает официальный мультиархитектурный образ из Docker Hub (добавьте `--build`, чтобы собрать локально из исходников)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Хотите использовать PostgreSQL 16 вместо SQLite?** Добавьте `POSTGRES_PASSWORD=<strong-db-secret>` в `deploy/.env` и подключите дополнительный compose-файл для Postgres:
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **Предпочитаете быстрый запуск одной командой без клонирования репозитория?** Выполните `docker pull cinderdesk/cinderdesk:latest` (пример автономного `docker run` см. в [guides/deployment.md](../guides/deployment.md)).

#### Шаг 3. Проверьте состояние и получите публичный ключ сервера

```bash
# 1. Убедитесь, что CinderDesk готов к работе (должен вернуть {"status":"ready"})
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Выведите публичный ключ сервера RustDesk (его нужно вставить в клиенты RustDesk)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Шаг 4. Закройте порт `21114` через HTTPS (Caddy — автоматический TLS Let's Encrypt)

Вход в промышленной среде и подключения браузерного WebClient требуют HTTPS/WSS. Настройка [Caddy](https://caddyserver.com/) занимает всего 5 строк (см. [deploy/Caddyfile.example](../deploy/Caddyfile.example) или [deploy/nginx.conf.example](../deploy/nginx.conf.example) для Nginx):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Перезагрузите Caddy и проверьте доступность по HTTPS:

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Шаг 5. Войдите в веб-консоль

1. Откройте `https://rd.example.com` в браузере и войдите с учётными данными `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`.
2. Переключить язык интерфейса можно в любой момент через значок глобуса в правом верхнем углу (поддерживается 10 языков).
3. *(Опционально)* Удалите `CINDER_BOOTSTRAP_ADMIN_PASSWORD` из `deploy/.env` после первого входа. Создать пользователя вручную внутри distroless-контейнера можно в любой момент (передавайте пароль через `--password-stdin`, чтобы избежать эха в TTY):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Способ B: Один бинарный файл + `systemd` (Bare-Metal Linux)

Если вы предпочитаете запускать CinderDesk нативно без Docker:

#### Вариант B1 — Скачать готовый релизный бинарник (быстрее всего)

Скачайте архив со статическим бинарным файлом (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` или `aarch64-apple-darwin`) и `SHA256SUMS.txt` со страницы [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest):

```bash
# Пример для Linux x86_64 (замените v1.1.1 на актуальный тег релиза)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Вариант B2 — Сборка из исходного кода

**Требования**: стабильный тулчейн Rust, `protoc` (компилятор Protocol Buffers), Node.js 22+ и `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Сборка встроенной веб-консоли React (требуется до компиляции `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Компиляция единого релизного исполняемого файла
cargo build --release --locked --bin cinderdesk

# 3. Установка бинарника и создание системного пользователя + каталога данных
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Создайте файл `/etc/cinderdesk/cinderdesk.env`:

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

Инициализируйте ключи, создайте первого администратора, выполните диагностику и запустите `systemd`:

```bash
# Сгенерировать пару ключей сервера и вывести публичный ключ
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Создать начальную учётную запись администратора (интерактивный скрытый ввод пароля)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Проверить ключи, базу данных и порты перед запуском
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Установить и запустить юнит systemd
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

Затем настройте Caddy или Nginx, как показано в [шаге 4](#шаг-4-закройте-порт-21114-через-https-caddy--автоматический-tls-lets-encrypt) (подробнее см. [guides/deployment.md](../guides/deployment.md)).

---

### Локальное тестирование (только Loopback, без TLS-прокси)

Для быстрой локальной проверки на собственной машине (HTTP разрешён на `127.0.0.1` / `localhost`):

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Затем откройте `http://127.0.0.1:21114`.

---

## Подключение первого клиента RustDesk

После запуска CinderDesk откройте страницу **Руководство по настройке (Setup Guide)** в веб-консоли (`https://rd.example.com`) — на ней отображаются точные параметры вашего сервера с кнопками копирования в один клик.

Либо введите эти четыре поля вручную в **RustDesk → Настройки → Сеть → Сервер ID/ретрансляции**:

| Поле клиента RustDesk | Значение |
|---|---|
| **ID-сервер** | `rd.example.com` *(по умолчанию порт `21116`)* |
| **Сервер ретрансляции** | `rd.example.com` *(по умолчанию порт `21117`)* |
| **API-сервер** | `https://rd.example.com` |
| **Ключ (Key)** | Вывод команды `cinderdesk keygen --data-dir /data` *(или `<data-dir>/id_ed25519.pub`)* |

После сохранения клиент RustDesk покажет внизу статус **«Готов» (Ready)** и сразу появится в разделе **Парк устройств (Fleet)** веб-консоли. Нажмите **Подключиться (Web)** на любом устройстве в сети, чтобы открыть сессию удалённого рабочего стола со сквозным шифрованием прямо в браузере.

Инструкции по мобильным клиентам, входу в клиент, синхронизации адресной книги и политикам допуска см. в [guides/client-setup.md](../guides/client-setup.md).

---

## Сетевые порты и межсетевой экран

| Порт | Протокол | Доступность | Назначение |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) за Caddy/Nginx | HTTP API, встроенная веб-консоль, админский SSE (`/admin/api/events`) и WebSocket-соединения браузерного WebClient (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Публичный | Тест типа NAT в RustDesk и битовая карта онлайн-статусов. |
| `21116` | TCP / UDP | Публичный | Рандеву-сигналинг RustDesk (`hbbs`), регистрация узлов, NAT hole-punching, посредничество WebRTC ICE и встроенный STUN RFC 5389 (`:21116/udp`). |
| `21117` | TCP | Публичный | Шифрованный TCP-ретранслятор RustDesk (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Опциональный внутренний обработчик Prometheus `/metrics` (отключается через `CINDER_DISABLE_METRICS=true`). |

Проверки состояния: `GET /healthz` (работоспособность процесса) и `GET /readyz` (готовность базы данных и среды выполнения).

---

## Архитектура рабочего пространства

| Крейт / Каталог | Назначение |
|---|---|
| `crates/cinder-proto` | Вендоризованные protobuf-определения протокола RustDesk (`prost`), фреймовые кодеки и libsodium-совместимая криптография на чистом Rust (`id_ed25519` / KeyExchange v0 и v1). |
| `crates/cinder-core` | Общая конфигурация, доменные модели, in-memory конечный автомат присутствия/намерений/сессий `RuntimeHub`, AEAD-конверт секретов (`master.key`) и примитивы допуска/аутентификации. |
| `crates/cinder-store` | Абстракция хранилища с двумя движками: встроенный **SQLite** (режим WAL) и **PostgreSQL 16+** (с рекомендательной блокировкой лидера для переключения Active-Standby). |
| `crates/cinder-signal` | `:21115` тест NAT и битовая карта онлайн-статусов, `:21116` UDP/TCP-сигналинг, привязка идентификатора цели на уровне соединения и посредничество WebRTC ICE-кандидатов. |
| `crates/cinder-relay` | `:21117` двунаправленный zero-copy TCP-ретранслятор с квотами тикетов, плавным дренированием соединений (graceful drain) и учётом трафика/аудита сессий. |
| `crates/cinder-api` | `:21114` клиентский API RustDesk (`/api/*`), админский REST + объединённый SSE API (`/admin/api/*`), WebSocket-мосты для браузерного WebClient (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, опциональный внутренний Prometheus `/metrics` и раздача SPA через `rust-embed`. |
| `crates/cinderdesk` | Точка входа единого CLI-бинарника (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) и оркестратор поэтапного плавного завершения работы. |
| `web/` | SPA-консоль на React 19 + TypeScript + Vite и лениво загружаемый WebClient, статически встраиваемые в `cinder-api` на этапе компиляции. |

---

## Интернационализация (i18n)

Веб-консоль CinderDesk, интерфейс входа и браузерный клиент удалённого рабочего стола поддерживают **10 языков** из коробки:

| Код | Язык | README |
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

Все языковые пакеты интерфейса (кроме английского) динамически разделены на чанки и подгружаются по требованию, сохраняя строгий бюджет начального JS-бандла `< 150 KiB` в gzip.

---

## Справочник переменных окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | Каталог с `id_ed25519`, `master.key` и базой данных SQLite по умолчанию. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL файла SQLite или строка подключения PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(не задано)* | Публичное имя хоста/IP, анонсируемое для relay-эндпоинтов (`<host>:21117`) и инструкции настройки клиента. |
| `CINDER_PUBLIC_WEB_URL` | *(не задано)* | Публичный базовый URL веб-консоли с `https://` (**обязателен для OIDC SSO callback** и проверок Origin в WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Список разрешённых relay-эндпоинтов `host:port` через запятую. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Принудительно направлять все подключения между клиентами RustDesk через сервер ретрансляции. |
| `CINDER_STUN_MODE` | `builtin` | Режим встроенного STUN RFC 5389 на `:21116/udp`: `builtin` (по умолчанию, без сторонних серверов), `disabled` или `custom`. |
| `CINDER_ICE_SERVERS` | *(не задано)* | Список пользовательских URL STUN/TURN через запятую (обязательно при `CINDER_STUN_MODE=custom`; опциональное добавление TURN в режиме `builtin`). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Список IP или CIDR доверенных обратных прокси через запятую для разбора крайнего правого недоверенного `X-Forwarded-For` и `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Адрес привязки для нативных портов RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Адрес привязки для HTTP/WS API (`21114`). |
| `CINDER_MASTER_KEY` | *(автогенерируемый файл)* | 32-байтовый мастер-ключ шифрования в hex/base64, переопределяющий `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Внутренний обработчик Prometheus `/metrics` (отключается через `CINDER_DISABLE_METRICS=true`; опционально защищается с помощью `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(не задано)* | Одноразовые учётные данные администратора для начальной инициализации при пустой таблице `users`. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(не задано)* | Список внутренних имён хостов IdP через запятую, которым разрешено разрешаться в приватные/loopback IP-адреса для корпоративного OIDC SSO. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Аварийный режим только для LAN/разработки, разрешающий refresh-cookie администратора без флага `Secure` по обычному HTTP (никогда не включайте в публичном интернете). |

Полный список подкоманд CLI, процедуры резервного копирования и восстановления, миграцию с `hbbs` и отказоустойчивость PostgreSQL HA см. в [guides/operations-and-ha.md](../guides/operations-and-ha.md).

---

## Разработка и проверка

```bash
# Проверка типов фронтенда, линтинг, unit/компонентные/i18n-тесты, продакшен-сборка и контроль бюджета бандла
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Форматирование Rust, строгий clippy и полный набор тестов (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Опционально: тесты соответствия двух движков, ACL, сигналинга и HA-переключения на реальном PostgreSQL 16
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## Лицензия

Распространяется под лицензией [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE).
