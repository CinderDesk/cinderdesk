<div align="center">

# 🔥 CinderDesk

**순수 Rust 기반 단일 바이너리 RustDesk 서버(`hbbs` + `hbbr`), 엔터프라이즈 컨트롤 플레인, 플러그인 없는 내장 브라우저 원격 데스크톱 콘솔.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#개요)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#국제화-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <strong>한국어</strong> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

</div>

---

## 개요

**CinderDesk**는 RustDesk 프로토콜(`1.4.1+ / 1.5.x`)과 완전히 호환되는 시그널링 및 릴레이 서버, 네이티브 Rust HTTP/WebSocket API, RBAC/ACL 컨트롤 플레인, 그리고 정적으로 내장된 React 19 SPA 콘솔 + WebCodecs 기반 브라우저 원격 데스크톱을 **런타임 의존성이 전혀 없는 단일 바이너리**로 통합했습니다.

### 주요 특징

- **단일 바이너리, 제로 런타임 의존성**: Rust 시그널링(`:21115`/`:21116`), 제로 카피(zero-copy) TCP 릴레이(`:21117`), HTTP/SSE/WS API(`:21114`), 정적으로 내장된 React 19 UI가 약 15 MB 크기의 단일 정적 바이너리에 모두 포함됩니다.
- **내장 브라우저 원격 데스크톱(WebClient)**:
  - **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**를 통해 Chrome/Edge 120+, Firefox 130+, Safari 17.4+에서 별도 플러그인 없이 바로 원격 데스크톱을 사용할 수 있습니다.
  - RustDesk KeyExchange v0/v1을 사용하여 `/ws/id` 및 `/ws/relay` 구간에서 브라우저 ↔ 호스트 간 종단간 암호화(E2EE) 세션을 제공합니다.
  - 화면을 가리지 않는 플로팅 **옵션** 및 **클립보드** 팝오버: 마우스 휠 반전(자연스러운 스크롤), 휠 스크롤 속도(`0.5×–2×`), Ctrl/Cmd 키 전환, 화질(`Low`/`Balanced`/`Best`), 최대 FPS(`Auto`/`30`/`60`), 선호 비디오 코덱(`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), 원격 커서 표시 전환, 연결 해제 시 화면 잠금, 원격 입력 차단, 프라이버시 모드, 화면 새로고침, 원격 화면 잠금.
- **10개 언어 지원 웹 콘솔 및 WebClient(지연 로딩 i18n)**:
  - **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский, Português (Brasil)**를 기본 지원하며, 브라우저 언어를 자동 감지하고 초기 번들 크기를 늘리지 않습니다.
- **엔터프라이즈 접근 제어 및 인증**:
  - 3가지 접근 허용 모드(`open`, `authenticated_only`, `strict_acl`), 사용자 그룹, 디바이스 그룹, `ro`/`rw`/`full` ACL, 개인/공유 RustDesk 주소록을 지원합니다.
  - 구성 가능한 유니코드 비밀번호 정책을 갖춘 로컬 계정, **RFC 6238 TOTP 2FA** + 일회용 복구 코드, JIT 프로비저닝을 지원하는 **OIDC Single Sign-On(PKCE S256)**을 제공합니다.
- **실시간 플릿 모니터링 및 통합 감사 로그**:
  - 실시간 SSE 접속 상태 스트림, 즉시 강제 종료를 지원하는 활성 릴레이 세션 모니터, 전송 경로(`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`)가 기록되는 세션 중심 연결/파일/보안 감사 로그 및 CSV/JSON 내보내기를 제공합니다.
- **듀얼 스토리지 엔진 및 고가용성(HA) 장애 조치**:
  - 단일 노드 배포를 위한 내장 **SQLite**(WAL 모드, 외부 서비스 불필요)와 고가용성을 위한 어드바이저리 리더 락 기반 액티브-스탠바이 장애 조치를 지원하는 **PostgreSQL 16+** 중 선택할 수 있습니다.
- **강화된 암호화 구현**:
  - 순수 Rust libsodium 호환 `ed25519-dalek 3.0` + `x25519-dalek 3.0`(`curve25519-dalek 5.x`) + `XSalsa20Poly1305`(`RUSTSEC` 취약점 0건, 예외 처리 0건) 및 AEAD `master.key` 시크릿 봉투 암호화를 적용했습니다.

---

## 워크스페이스 아키텍처

| 크레이트 / 디렉터리 | 역할 |
|---|---|
| `crates/cinder-proto` | 업스트림 RustDesk protobuf 와이어 정의(`prost`), 프레이밍 코덱, 순수 Rust libsodium 호환 암호화(`id_ed25519` / KeyExchange v0 및 v1). |
| `crates/cinder-core` | 공통 설정, 도메인 모델, 인메모리 `RuntimeHub` 접속 상태/인텐트/세션 상태 머신, AEAD 시크릿 봉투(`master.key`), 접근 제어 및 인증 프리미티브. |
| `crates/cinder-store` | 내장 **SQLite**(WAL 모드)와 **PostgreSQL 16+**(액티브-스탠바이 장애 조치용 어드바이저리 리더 락 포함)를 지원하는 듀얼 엔진 스토리지 추상화 계층. |
| `crates/cinder-signal` | `:21115` NAT 테스트 및 온라인 비트맵, `:21116` UDP/TCP 시그널링, 연결별 대상 식별자 고정(target-identity pinning), WebRTC ICE 후보 중계. |
| `crates/cinder-relay` | `:21117` 티켓 쿼터, 그레이스풀 드레인, 세션 바이트/감사 집계를 지원하는 제로 카피 양방향 TCP 릴레이. |
| `crates/cinder-api` | `:21114` RustDesk 클라이언트 API(`/api/*`), 관리자 REST + 병합(coalesced) SSE API(`/admin/api/*`), 브라우저 WebClient WebSocket 브리지(`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, 선택적 내부 Prometheus `/metrics`, `rust-embed` SPA 서빙. |
| `crates/cinderdesk` | 단일 바이너리 CLI 진입점(`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) 및 단계별 그레이스풀 셧다운 오케스트레이터. |
| `web/` | 컴파일 시 `cinder-api`에 정적으로 내장되는 React 19 + TypeScript + Vite SPA 콘솔 및 지연 로딩 WebClient. |

---

## 빠른 시작

### 옵션 1: Docker Compose(SQLite, 단일 노드)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- 기본적으로 `21114` 포트는 TLS 리버스 프록시(Caddy/Nginx) 뒤에 배치할 수 있도록 `127.0.0.1:21114`에 바인딩됩니다.
- `CINDER_BOOTSTRAP_ADMIN_*`는 `users` 테이블이 비어 있을 때 **최초 1회만** 적용됩니다. 언제든 수동으로 사용자를 생성하려면 다음 명령을 실행하세요.

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### 옵션 2: Docker Compose(PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### 옵션 3: 소스에서 직접 빌드 및 실행

**사전 요구 사항**: Rust 안정(stable) 툴체인, `protoc`(Protocol Buffers 컴파일러), Node.js 22+, `pnpm`.

```bash
# 1. 내장 웹 콘솔 에셋 빌드 (`cinder-api` 컴파일 전에 필수)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 단일 릴리스 바이너리 빌드
cargo build --release --bin cinderdesk

# 3. 사전 점검 실행 및 서버 시작 (기본값: ./data 내 SQLite)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

systemd 기반 배포는 [deploy/cinderdesk.service](../deploy/cinderdesk.service)를 참고하세요.

---

## 네트워크 포트 및 브라우저 WebClient(HTTPS / WSS)

| 포트 | 프로토콜 | 용도 |
|---|---|---|
| `21114` | TCP | HTTP API, 내장 웹 콘솔, 관리자 SSE(`/admin/api/events`), 브라우저 WebClient WebSocket(`/ws/id`, `/ws/relay`). 앞단에 TLS 리버스 프록시를 두고 `CINDER_TRUSTED_PROXIES`를 설정하세요. |
| `21115` | TCP | RustDesk NAT 유형 테스트 및 온라인 상태 비트맵. |
| `21116` | TCP / UDP | RustDesk 랑데부 시그널링(`hbbs`), 기기 등록, 홀 펀칭(punch-hole), WebRTC ICE 중계. |
| `21117` | TCP | RustDesk 릴레이(`hbbr`). |

헬스 체크 엔드포인트: `GET /healthz`(프로세스 활성 상태) 및 `GET /readyz`(스토리지 준비 상태).

### 브라우저 WebClient 요구 사항 및 리버스 프록시

- **TLS 필수**: 프로덕션 로그인과 WebClient WebSocket 업그레이드에는 HTTPS/WSS가 필요합니다(`CINDER_TRUSTED_PROXIES`에 일치하는 피어에서 전달된 `X-Forwarded-Proto: https` 또는 로컬 평가용 루프백 `127.0.0.1`/`::1`).
- **리버스 프록시 템플릿**: WebSocket Upgrade 헤더, 버퍼링 없는 SSE 스트리밍, 1시간 유휴 타임아웃이 구성된 즉시 사용 가능한 설정 파일이 [deploy/nginx.conf.example](../deploy/nginx.conf.example) 및 [deploy/Caddyfile.example](../deploy/Caddyfile.example)에 포함되어 있습니다.
- **브라우저 요구 사항**: WebCodecs `VideoDecoder`와 `OffscreenCanvas`가 활성화된 Chrome/Edge 120+, Safari 17.4+, Firefox 130+.
- **전송 방식 안내**: 브라우저 WebClient 세션은 종단간 암호화된 RustDesk 프레임을 `/ws/relay`를 통해 터널링하므로, 브라우저 네이티브 소켓 제약 없이 기업 방화벽 환경과 모든 RustDesk `1.4.1+ / 1.5.x` 호스트에서 안정적으로 동작합니다.

---

## 국제화 (i18n)

CinderDesk의 웹 콘솔, 로그인 플로우, 브라우저 원격 데스크톱 클라이언트는 **10개 언어**를 기본 지원합니다.

| 코드 | 언어 | README |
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

영어를 제외한 모든 UI 언어 팩은 동적으로 코드 분할되어 필요 시 지연 로딩되므로, 초기 JS 번들 크기를 gzip 기준 `< 150 KiB` 이하로 엄격히 유지합니다.

---

## 환경 변수 레퍼런스

| 변수 | 기본값 | 설명 |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | `id_ed25519`, `master.key` 및 기본 SQLite 데이터베이스를 저장하는 디렉터리. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 파일 URL 또는 PostgreSQL 연결 URI(`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(미설정)* | 릴레이 엔드포인트(`<host>:21117`) 및 클라이언트 설정 가이드에 안내되는 공개 호스트명/IP. |
| `CINDER_PUBLIC_WEB_URL` | *(미설정)* | 웹 콘솔의 공개 `https://` 기본 URL(**OIDC SSO 콜백** 및 WebClient Origin 검증에 필수). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 쉼표로 구분된 허용 릴레이 `host:port` 엔드포인트 목록. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 가장 오른쪽의 신뢰할 수 없는(rightmost-untrusted) `X-Forwarded-For` 및 `X-Forwarded-Proto` 해석 시 신뢰할 리버스 프록시 IP 또는 CIDR 목록(쉼표 구분). |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 네이티브 포트(`21115`/`21116`/`21117`) 바인딩 주소. |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API(`21114`) 바인딩 주소. |
| `CINDER_MASTER_KEY` | *(자동 생성 파일)* | `<data-dir>/master.key`를 재정의하는 Hex/base64 형식의 32바이트 마스터 암호화 키. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 내부 Prometheus `/metrics` 리스너(`CINDER_DISABLE_METRICS=true`로 비활성화 가능, `CINDER_METRICS_TOKEN`과 함께 사용). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(미설정)* | `users` 테이블이 비어 있을 때 한 번만 적용되는 초기 관리자 계정 정보. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 일반 HTTP에서 `Secure` 플래그가 없는 관리자 리프레시 쿠키를 허용하는 긴급 LAN/개발 전용 옵션(공용 인터넷 환경에서는 절대 활성화 금지). |

---

## 운영, 마이그레이션 및 재해 복구

### 기존 `hbbs` SQLite 데이터 가져오기

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### 백업 및 복구(핵심 키 + 데이터베이스)

항상 데이터베이스와 `CINDER_DATA_DIR` 내부의 암호화 키 파일을 **모두** 함께 백업하세요.

1. **`id_ed25519` / `id_ed25519.pub`** — RustDesk 클라이언트가 신뢰하는 서버 신원 키 쌍.
2. **`master.key`**(또는 `CINDER_MASTER_KEY`) — 저장된 주소록 비밀번호와 시크릿을 암호화하는 AEAD 봉투 키.
3. **데이터베이스**:
   - **SQLite**: `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"` 명령으로 온라인 백업.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump`로 백업하고 `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`로 복원.

트래픽을 열기 전에 무결성을 검증하세요.

```bash
# SQLite 복원 점검
cinderdesk doctor --data-dir /data --skip-port-checks

# PostgreSQL 복원 점검
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### PostgreSQL 액티브-스탠바이 장애 조치

PostgreSQL 모드에서 CinderDesk는 시작 시 세션 범위의 어드바이저리 리더 락(`PG_LEADER_LOCK_KEY`)을 획득합니다. 프라이머리 노드가 락 세션을 잃으면 정해진 드레인 시간 예산 내에 안전 차단(fail-closed) 종료 절차에 들어가며, 동일한 `CINDER_DATABASE_URL`, `id_ed25519`, `master.key`를 공유하는 스탠바이 노드가 중단 없이 역할을 이어받습니다.

### `v0.5.0`에서 `v1.0.0`으로 업그레이드 및 롤백

1. **업그레이드 전 백업**: 데이터베이스와 함께 `id_ed25519` 및 `master.key`의 스냅샷을 확보하세요.
2. **PostgreSQL HA 업그레이드 순서**: 마이그레이션 `0005`–`0006`이 깔끔하게 실행되도록 모든 **스탠바이** 노드를 **먼저** 중지하거나 `v1.0.0`으로 업그레이드한 뒤, **프라이머리** 노드를 업그레이드하고 시작하세요.
3. **선택적 오프라인 TOTP 복구 코드 마이그레이션**: `cinderdesk migrate-recovery-codes --data-dir /data`를 실행하거나, 다음 복구 코드 사용 시 지연 마이그레이션되도록 둘 수 있습니다.
4. **지원되는 롤백 방법**: 업그레이드 전 데이터베이스 백업을 `id_ed25519` 및 `master.key`와 함께 복원하세요.

---

## 개발 및 검증

```bash
# 프론트엔드 타입 체크, 린트, 단위/컴포넌트/i18n 테스트, 프로덕션 빌드 및 번들 예산 검사
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Rust 포맷팅, 엄격한 clippy 검사 및 전체 테스트 스위트(SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 선택 사항: 실제 PostgreSQL 16 듀얼 엔진 호환성, ACL, 시그널링 및 HA 장애 조치 테스트 포함
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## 라이선스

[GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE) 라이선스에 따라 배포됩니다.
