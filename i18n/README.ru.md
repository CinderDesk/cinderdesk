<div align="center">

# 🔥 CinderDesk

**Сервер RustDesk (`hbbs` + `hbbr`) на чистом Rust в одном исполняемом файле, корпоративная панель управления и встроенный браузерный клиент удалённого рабочего стола без плагинов.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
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

</div>

---

## Обзор

**CinderDesk** объединяет совместимый на уровне протокола сервер сигналинга и ретрансляции RustDesk (`1.4.1+ / 1.5.x`), нативный HTTP/WebSocket API на Rust, панель управления с RBAC/ACL, а также статически встроенную веб-консоль на React 19 и браузерный клиент удалённого рабочего стола на базе WebCodecs — всё это скомпилировано в **один исполняемый файл без каких-либо зависимостей времени выполнения**.

### Ключевые возможности

- **Один бинарный файл без runtime-зависимостей**: сигналинг на Rust (`:21115`/`:21116`), zero-copy TCP-ретранслятор (`:21117`), HTTP/SSE/WS API (`:21114`) и статически встроенный интерфейс React 19 в одном статическом бинарном файле размером около 15 МБ.
- **Встроенный браузерный клиент удалённого рабочего стола (WebClient)**:
  - Удалённый рабочий стол без плагинов прямо в Chrome/Edge 120+, Firefox 130+ и Safari 17.4+ на базе **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - Сквозное шифрование (E2EE) сессий браузер ↔ хост поверх `/ws/id` и `/ws/relay` с использованием RustDesk KeyExchange v0/v1.
  - Компактные всплывающие панели **Параметры** и **Буфер обмена**: инверсия колеса мыши (естественная прокрутка), скорость прокрутки (`0.5×–2×`), перестановка Ctrl/Cmd, качество изображения (`Low`/`Balanced`/`Best`), максимальный FPS (`Auto`/`30`/`60`), предпочтительный видеокодек (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), отображение удалённого курсора, блокировка при отключении, блокировка удалённого ввода, режим приватности, обновление экрана и блокировка удалённого экрана.
- **Веб-консоль и WebClient на 10 языках (ленивая загрузка i18n)**:
  - Нативная поддержка **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский и Português (Brasil)** с автоматическим определением локали браузера и без раздувания начального бандла.
- **Корпоративный контроль доступа и аутентификация**:
  - Три режима допуска (`open`, `authenticated_only`, `strict_acl`), группы пользователей и устройств, списки контроля доступа (ACL) `ro`/`rw`/`full`, а также личные и общие адресные книги RustDesk.
  - Локальные учётные записи с настраиваемыми политиками Unicode-паролей, **RFC 6238 TOTP 2FA** + одноразовые коды восстановления и **OIDC Single Sign-On (PKCE S256)** с JIT-провизионированием.
- **Мониторинг парка устройств в реальном времени и единый журнал аудита**:
  - Живой SSE-поток статусов онлайн, монитор активных relay-сессий с мгновенным отключением и ориентированный на сессии журнал аудита подключений, передачи файлов и событий безопасности с указанием транспорта (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) и экспортом в CSV/JSON.
- **Два движка хранения и отказоустойчивость (HA)**:
  - Встроенный **SQLite** (режим WAL, без внешних сервисов) для одноузловых развёртываний или **PostgreSQL 16+** с рекомендательной блокировкой лидера для отказоустойчивого переключения Active-Standby.
- **Усиленная криптография**:
  - Совместимые с libsodium реализации на чистом Rust: `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (ноль уязвимостей `RUSTSEC`, ноль исключений) и AEAD-конверт секретов `master.key`.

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
| `crates/cinderdesk` | Точка входа единого CLI-бинарника (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) и оркестратор поэтапного плавного завершения работы. |
| `web/` | SPA-консоль на React 19 + TypeScript + Vite и лениво загружаемый WebClient, статически встраиваемые в `cinder-api` на этапе компиляции. |

---

## Быстрый старт

### Вариант 1: Docker Compose (SQLite, один узел)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- По умолчанию порт `21114` привязан к `127.0.0.1:21114` для размещения за обратным TLS-прокси (Caddy/Nginx).
- Переменные `CINDER_BOOTSTRAP_ADMIN_*` срабатывают **один раз** при пустой таблице `users`. Создать пользователя вручную можно в любой момент:

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Вариант 2: Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### Вариант 3: Сборка и запуск из исходного кода

**Требования**: стабильный тулчейн Rust, `protoc` (компилятор Protocol Buffers), Node.js 22+ и `pnpm`.

```bash
# 1. Сборка ресурсов встроенной веб-консоли (требуется до компиляции `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Сборка единого релизного исполняемого файла
cargo build --release --bin cinderdesk

# 3. Предстартовая диагностика и запуск сервера (по умолчанию SQLite в ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

Для развёртывания через systemd см. [deploy/cinderdesk.service](../deploy/cinderdesk.service).

---

## Сетевые порты и браузерный WebClient (HTTPS / WSS)

| Порт | Протокол | Назначение |
|---|---|---|
| `21114` | TCP | HTTP API, встроенная веб-консоль, админский SSE (`/admin/api/events`) и WebSocket-соединения браузерного WebClient (`/ws/id`, `/ws/relay`). Размещайте за обратным TLS-прокси и настройте `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | Тест типа NAT в RustDesk и битовая карта онлайн-статусов. |
| `21116` | TCP / UDP | Рандеву-сигналинг RustDesk (`hbbs`), регистрация, NAT hole-punching и посредничество WebRTC ICE. |
| `21117` | TCP | Ретранслятор RustDesk (`hbbr`). |

Проверки состояния: `GET /healthz` (работоспособность процесса) и `GET /readyz` (готовность хранилища).

### Требования к браузерному WebClient и обратный прокси

- **Требование TLS**: вход в промышленной среде и обновление соединений WebSocket для WebClient требуют HTTPS/WSS (`X-Forwarded-Proto: https` от узла, соответствующего `CINDER_TRUSTED_PROXIES`, либо loopback `127.0.0.1`/`::1` для локального тестирования).
- **Шаблоны обратного прокси**: готовые конфигурации с заголовками WebSocket Upgrade, потоковой передачей SSE без буферизации и 1-часовым таймаутом простоя находятся в [deploy/nginx.conf.example](../deploy/nginx.conf.example) и [deploy/Caddyfile.example](../deploy/Caddyfile.example).
- **Требования к браузеру**: Chrome/Edge 120+, Safari 17.4+ или Firefox 130+ с включёнными WebCodecs `VideoDecoder` и `OffscreenCanvas`.
- **Примечание о транспорте**: сессии браузерного WebClient туннелируют сквозно зашифрованные кадры RustDesk через `/ws/relay`, благодаря чему стабильно работают через корпоративные межсетевые экраны и со всеми хостами RustDesk `1.4.1+ / 1.5.x` без ограничений нативных сокетов браузера.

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
| `CINDER_DATA_DIR` | `./data` | Каталог с `id_ed25519`, `master.key` и базой данных SQLite по умолчанию. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL файла SQLite или строка подключения PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(не задано)* | Публичное имя хоста/IP, анонсируемое для relay-эндпоинтов (`<host>:21117`) и инструкции настройки клиента. |
| `CINDER_PUBLIC_WEB_URL` | *(не задано)* | Публичный базовый URL веб-консоли с `https://` (**обязателен для OIDC SSO callback** и проверок Origin в WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Список разрешённых relay-эндпоинтов `host:port` через запятую. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Список IP или CIDR доверенных обратных прокси через запятую для разбора крайнего правого недоверенного `X-Forwarded-For` и `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Адрес привязки для нативных портов RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Адрес привязки для HTTP/WS API (`21114`). |
| `CINDER_MASTER_KEY` | *(автогенерируемый файл)* | 32-байтовый мастер-ключ шифрования в hex/base64, переопределяющий `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Внутренний обработчик Prometheus `/metrics` (задайте `CINDER_DISABLE_METRICS=true` для отключения; используйте вместе с `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(не задано)* | Одноразовые учётные данные администратора для начальной инициализации при пустой таблице `users`. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Аварийный режим только для LAN/разработки, разрешающий refresh-cookie администратора без флага `Secure` по обычному HTTP (никогда не включайте в публичном интернете). |

---

## Эксплуатация, миграция и аварийное восстановление

### Импорт существующих данных SQLite из `hbbs`

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Резервное копирование и восстановление (критические ключи + БД)

Всегда создавайте резервные копии **и базы данных, и криптографических файлов** внутри `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** — пара ключей идентификации сервера, которой доверяют клиенты RustDesk.
2. **`master.key`** (или `CINDER_MASTER_KEY`) — ключ AEAD-конверта, шифрующий сохранённые пароли адресных книг и секреты.
3. **База данных**:
   - **SQLite**: онлайн-бэкап командой `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` и восстановление через `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Проверьте целостность перед подачей трафика:

```bash
# Проверка после восстановления SQLite
cinderdesk doctor --data-dir /data --skip-port-checks

# Проверка после восстановления PostgreSQL
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### Отказоустойчивое переключение PostgreSQL Active-Standby

В режиме PostgreSQL CinderDesk при запуске захватывает сессионную рекомендательную блокировку лидера (`PG_LEADER_LOCK_KEY`). Если основной узел (primary) теряет сессию блокировки, он переходит в безопасное завершение работы (fail-closed) в пределах заданного бюджета дренирования, а резервный узел (standby), использующий те же `CINDER_DATABASE_URL`, `id_ed25519` и `master.key`, бесшовно принимает управление.

### Обновление с `v0.5.0` до `v1.0.0` и откат

1. **Сделайте резервную копию до обновления**: снимите снапшот базы данных вместе с `id_ed25519` и `master.key`.
2. **Порядок обновления для PostgreSQL HA**: **сначала** остановите или обновите до `v1.0.0` все **резервные (standby)** узлы, и только затем обновляйте и запускайте **основной (primary)** узел, чтобы миграции `0005`–`0006` выполнились корректно.
3. **Опциональная офлайн-миграция кодов восстановления TOTP**: выполните `cinderdesk migrate-recovery-codes --data-dir /data` (либо оставьте ленивую миграцию при следующем использовании кода).
4. **Поддерживаемый откат**: восстановите резервную копию базы данных до обновления вместе с `id_ed25519` и `master.key`.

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
