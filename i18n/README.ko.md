<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**순수 Rust 기반 단일 바이너리 RustDesk 서버(`hbbs` + `hbbr`), 엔터프라이즈 컨트롤 플레인, 플러그인 없는 내장 브라우저 원격 데스크톱 콘솔.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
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

<p>
  <a href="#빠른-시작">빠른 시작</a> •
  <a href="#문서">문서</a> •
  <a href="#네트워크-포트-및-방화벽">포트 및 방화벽</a> •
  <a href="#첫-번째-rustdesk-클라이언트-연결">클라이언트 설정</a> •
  <a href="#환경-변수-레퍼런스">환경 설정</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="CinderDesk 웹 콘솔 개요" width="100%" />
</picture>

</div>

---

## 개요

**CinderDesk**는 RustDesk 프로토콜(`1.4.1+` / `1.5.x`)과 완전히 호환되는 시그널링 및 릴레이 서버, 네이티브 Rust HTTP/WebSocket API, 엔터프라이즈 RBAC/ACL 컨트롤 플레인, 그리고 정적으로 내장된 React 19 웹 콘솔 + WebCodecs 기반 브라우저 원격 데스크톱을 **런타임 의존성이 전혀 없는 단일 바이너리**로 통합했습니다.

### 주요 특징

- **단일 바이너리, 제로 런타임 의존성**: Rust 시그널링(`:21115`/`:21116`), 내장 RFC 5389 STUN(`:21116/udp`), 제로 카피(zero-copy) TCP 릴레이(`:21117`), HTTP/SSE/WS API(`:21114`), 정적으로 내장된 React 19 UI가 약 15 MB 크기의 단일 정적 바이너리에 모두 포함됩니다. **Docker Hub**(`cinderdesk/cinderdesk`)와 **GHCR**(`ghcr.io/cinderdesk/cinderdesk`)의 멀티 아키텍처(`linux/amd64`, `linux/arm64`) 이미지 및 GitHub Releases의 사전 빌드된 정적 바이너리로 배포됩니다.
- **내장 브라우저 원격 데스크톱(WebClient)**:
  - **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**를 통해 Chrome/Edge 120+, Firefox 130+, Safari 17.4+에서 별도 플러그인 없이 바로 원격 데스크톱을 사용할 수 있습니다.
  - **직접 WebRTC DataChannel P2P + 원활한 `/ws/relay` 폴백**: 내장 STUN 서버와 DTLS 지문 고정(fingerprint pinning)을 활용한 RustDesk `1.5.x` 호스트와의 자동 P2P 홀 펀칭, `1.4.x` 호스트나 대칭형 NAT 환경에서의 자동 `/ws/relay` 폴백, KeyExchange v1(`SignedId` + X25519 + XSalsa20-Poly1305) 기반 종단간 암호화(E2EE), 툴바의 실시간 **전송 배지**(`WebRTC Direct` / `Relay`) 및 RTT/FPS/코덱 텔레메트리를 제공합니다.
  - **완전한 네이티브 IME / 한중일(CJK) 입력 및 암호화된 비밀번호 저장**: 브라우저 네이티브 IME 조합(`compositionend` / 유니코드 `KeyEvent::chr`)이 macOS, Windows, Linux 대상에서 매끄럽게 동작하며, 사용자별·디바이스별 선택적 **비밀번호 기억하기(Remember Password)** 기능은 AES-256-GCM(`master.key`)으로 안전하게 암호화되어 저장됩니다.
  - 화면을 가리지 않는 플로팅 **옵션** 및 **클립보드** 팝오버: 마우스 휠 반전(자연스러운 스크롤), 휠 스크롤 속도(`0.5×–2×`), Ctrl/Cmd 키 전환, 화질(`Low`/`Balanced`/`Best`), 최대 FPS(`Auto`/`30`/`60`), 선호 비디오 코덱(`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), 다중 모니터 전환기, 원격 커서 표시 전환, 연결 해제 시 화면 잠금, 원격 입력 차단, 프라이버시 모드, 화면 새로고침, 원격 화면 잠금.
- **10개 언어 지원 웹 콘솔 및 WebClient(지연 로딩 i18n)**:
  - **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский, Português (Brasil)**를 기본 지원하며, 브라우저 언어를 자동 감지하고 초기 번들 크기를 늘리지 않습니다.
- **엔터프라이즈 접근 제어 및 인증**:
  - 3가지 접근 허용 모드(`open`, `authenticated_only`, `strict_acl`), 사용자 그룹, 디바이스 그룹, `ro`/`rw`/`full` ACL, 개인/공유 RustDesk 주소록을 지원합니다.
  - 구성 가능한 유니코드 비밀번호 정책을 갖춘 로컬 계정, **RFC 6238 TOTP 2FA** + 일회용 복구 코드, JIT 프로비저닝을 지원하는 **OIDC Single Sign-On(PKCE S256)**을 제공합니다.
- **실시간 플릿 모니터링 및 정확한 감사 로그**:
  - 실시간 SSE 접속 상태 스트림, 즉시 강제 종료를 지원하는 활성 릴레이 세션 모니터, 서버 검증 기반 WebClient WebRTC/Relay 귀속 정보, 실시간 활성 전송 경로 보강(`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), 오래되거나 좀비 상태가 된 세션의 자동 마감 처리, CSV/JSON 내보내기를 갖춘 세션 중심 연결/파일/보안 감사 로그를 제공합니다.
- **듀얼 스토리지 엔진 및 고가용성(HA) 장애 조치**:
  - 단일 노드 배포를 위한 내장 **SQLite**(WAL 모드, 외부 서비스 불필요)와 고가용성을 위한 어드바이저리 리더 락 기반 액티브-스탠바이 장애 조치를 지원하는 **PostgreSQL 16+** 중 선택할 수 있습니다.
- **강화된 암호화 구현**:
  - 순수 Rust libsodium 호환 `ed25519-dalek 3.0` + `x25519-dalek 3.0`(`curve25519-dalek 5.x`) + `XSalsa20Poly1305`(`RUSTSEC` 보안 권고 0건) 및 AEAD `master.key` 시크릿 봉투 암호화를 적용했습니다.

---

## 문서

| 가이드 | 학습 내용 |
|---|---|
| **[프로덕션 배포 가이드](../guides/deployment.md)** | Docker Compose(SQLite 및 PostgreSQL 16), 베어메탈 Linux + `systemd`, 소스 빌드, 방화벽 규칙, Caddy/Nginx HTTPS 리버스 프록시 구성. |
| **[RustDesk 클라이언트 설정 가이드](../guides/client-setup.md)** | Windows, macOS, Linux, iOS, Android RustDesk 클라이언트 구성, 서버 공개 키(Public Key) 확인, 로그인 및 주소록 동기화. |
| **[브라우저 WebClient 가이드](../guides/webclient.md)** | 브라우저 호환성, E2EE 및 WebRTC P2P + `/ws/relay` 폴백 아키텍처, 네이티브 IME 입력, 암호화된 비밀번호 저장, 플로팅 옵션 및 클립보드 제어. |
| **[접근 제어, OIDC SSO 및 보안](../guides/sso-and-security.md)** | 접근 허용 모드, RBAC/ACL 규칙, OIDC SSO 콜백 URL 및 IdP 설정 예시(Authentik, Keycloak, Entra ID, Google), TOTP 2FA, CLI 복구. |
| **[운영, 마이그레이션 및 HA 가이드](../guides/operations-and-ha.md)** | 전체 CLI 및 환경 변수 레퍼런스, `hbbs` 마이그레이션, 백업/복원, PostgreSQL 액티브-스탠바이 HA, Prometheus 메트릭. |
| **[문제 해결 및 FAQ](../guides/troubleshooting.md)** | 키 불일치 진단, 리버스 프록시 쿠키/WebSocket 오류, 릴레이 대 직접 P2P 동작, `cinderdesk doctor` 진단. |

---

## 빠른 시작

이 단계별 가이드를 따라 새로운 Linux 서버에 HTTPS가 적용된 CinderDesk 인스턴스를 구축하고, 5분 이내에 첫 번째 RustDesk 디바이스를 연결해 보세요.

### 시작하기 전에

1. **DNS 레코드**: 도메인 이름(예: `rd.example.com`)을 서버의 공인 IPv4(및 선택적 IPv6) 주소로 지정하세요.
2. **방화벽 규칙**: 서버 또는 클라우드 보안 그룹에서 다음 인바운드 포트를 여세요.
   - `80/tcp`, `443/tcp` — 웹 콘솔, 클라이언트 API, 브라우저 WebClient(`HTTPS`/`WSS`)용 TLS 리버스 프록시(Caddy 또는 Nginx).
   - `21115/tcp` — RustDesk NAT 테스트 및 온라인 상태 비트맵.
   - `21116/tcp` **및** `21116/udp` — RustDesk 랑데부 시그널링(`hbbs`) 및 홀 펀칭.
   - `21117/tcp` — RustDesk 암호화 릴레이(`hbbr`).
   - *(`21114/tcp`는 로컬 TLS 리버스 프록시만 접근할 수 있도록 `127.0.0.1`에 바인딩된 상태를 유지하세요.)*

---

### 방법 A: Docker Compose (권장 — SQLite 단일 노드)

공식 멀티 아키텍처(`linux/amd64` + `linux/arm64`) distroless 이미지는 **Docker Hub**(`cinderdesk/cinderdesk:latest`)와 **GHCR**(`ghcr.io/cinderdesk/cinderdesk:latest`) 양쪽에 배포됩니다.

#### 1단계: 저장소 클론 및 `.env` 파일 생성

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# RustDesk 클라이언트가 ID/Relay(:21116/:21117)에 사용할 공개 도메인 또는 IP
CINDER_PUBLIC_HOST=rd.example.com

# 웹 콘솔의 공개 HTTPS URL (OIDC SSO 및 WebClient Origin 검증에 필수)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# 일회성 초기 관리자 계정 (users 테이블이 비어 있을 때 최초 1회만 적용)
# 여러 문자 종류가 혼합된 최소 12자 이상이어야 합니다
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# 선택 사항: Docker Hub 대신 GHCR에서 이미지 풀
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### 2단계: CinderDesk 이미지 풀 및 시작

```bash
# Docker Hub에서 공식 멀티 아키텍처 이미지를 가져옵니다 (소스에서 로컬 빌드하려면 `--build` 추가)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **SQLite 대신 PostgreSQL 16을 사용하고 싶으신가요?** `deploy/.env`에 `POSTGRES_PASSWORD=<strong-db-secret>`을 추가하고 Postgres compose 파일을 함께 지정하세요.
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **저장소를 클론하지 않고 한 줄로 빠르게 실행하고 싶으신가요?** `docker pull cinderdesk/cinderdesk:latest`를 실행하세요(단독 `docker run` 예시는 [guides/deployment.md](../guides/deployment.md) 참고).

#### 3단계: 상태 확인 및 서버 공개 키(Public Key) 조회

```bash
# 1. CinderDesk 준비 상태 확인 ({"status":"ready"}가 반환되어야 합니다)
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. RustDesk 서버 공개 키 출력 (이 값을 RustDesk 클라이언트에 붙여넣습니다)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### 4단계: `21114` 포트 앞단에 HTTPS 구성 (Caddy — 자동 Let's Encrypt TLS)

프로덕션 환경의 로그인과 브라우저 WebClient 연결에는 HTTPS/WSS가 필수입니다. [Caddy](https://caddyserver.com/)를 사용하면 단 5줄로 구성할 수 있습니다(전체 예시는 [deploy/Caddyfile.example](../deploy/Caddyfile.example), Nginx는 [deploy/nginx.conf.example](../deploy/nginx.conf.example) 참고).

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Caddy를 리로드한 뒤 HTTPS 연결을 종단간 검증하세요.

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### 5단계: 웹 콘솔 로그인

1. 브라우저에서 `https://rd.example.com`을 열고 `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`로 로그인하세요.
2. 오른쪽 상단의 지구본 메뉴에서 언제든 UI 언어를 전환할 수 있습니다(10개 언어 지원).
3. *(선택 사항)* 최초 로그인 후 `deploy/.env`에서 `CINDER_BOOTSTRAP_ADMIN_PASSWORD`를 삭제하세요. distroless 컨테이너 내부에서 언제든 수동으로 사용자를 생성하려면 다음 명령을 실행합니다(TTY 에코를 방지하기 위해 `--password-stdin`으로 비밀번호 전달):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### 방법 B: 단일 바이너리 + `systemd` (베어메탈 Linux)

Docker 없이 CinderDesk를 네이티브로 실행하려면 다음 절차를 따르세요.

#### 옵션 B1 — 사전 빌드된 릴리스 바이너리 다운로드 (가장 빠름)

[GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest)에서 정적 바이너리 압축 파일(`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` 또는 `aarch64-apple-darwin`)과 `SHA256SUMS.txt`를 다운로드하세요.

```bash
# Linux x86_64 예시 (v1.1.1을 최신 릴리스 태그로 변경하세요)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### 옵션 B2 — 소스에서 직접 빌드

**사전 요구 사항**: Rust 안정(stable) 툴체인, `protoc`(Protocol Buffers 컴파일러), Node.js 22+, `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. 내장 React 웹 콘솔 빌드 (`cinder-api` 컴파일 전에 필수)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. 단일 릴리스 바이너리 컴파일
cargo build --release --locked --bin cinderdesk

# 3. 바이너리 설치 및 서비스 사용자 + 데이터 디렉터리 생성
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

`/etc/cinderdesk/cinderdesk.env` 파일을 생성합니다.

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

키를 초기화하고 첫 번째 관리자 계정을 생성한 뒤, 진단을 실행하고 `systemd` 서비스를 시작하세요.

```bash
# 서버 키 쌍 생성 및 공개 키 출력
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# 초기 관리자 계정 생성 (숨김 비밀번호를 대화형으로 입력)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# 시작 전 키, 데이터베이스, 포트 검증
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# systemd 유닛 설치 및 시작
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

그런 다음 [4단계](#4단계-21114-포트-앞단에-https-구성-caddy--자동-lets-encrypt-tls)와 같이 Caddy 또는 Nginx를 구성하세요(자세한 내용은 [guides/deployment.md](../guides/deployment.md) 참고).

---

### 로컬 평가 (루프백 전용, TLS 프록시 불필요)

로컬 머신에서 빠르게 테스트해 보려면 다음 명령을 실행하세요(`127.0.0.1` / `localhost`에서는 HTTP 허용).

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

그런 다음 브라우저에서 `http://127.0.0.1:21114`를 여세요.

---

## 첫 번째 RustDesk 클라이언트 연결

CinderDesk가 실행되면 웹 콘솔(`https://rd.example.com`)의 **설정 가이드(Setup Guide)** 페이지를 여세요. 각 서버 설정 항목별로 원클릭 복사 버튼과 함께 정확한 값이 표시됩니다.

또는 **RustDesk → 설정 → 네트워크 → ID/릴레이 서버**에 다음 네 가지 항목을 직접 입력할 수도 있습니다.

| RustDesk 클라이언트 항목 | 값 |
|---|---|
| **ID 서버** | `rd.example.com` *(기본 포트 `21116`)* |
| **릴레이 서버** | `rd.example.com` *(기본 포트 `21117`)* |
| **API 서버** | `https://rd.example.com` |
| **키(Key)** | `cinderdesk keygen --data-dir /data` 출력값 *(또는 `<data-dir>/id_ed25519.pub`)* |

저장하면 RustDesk 클라이언트 하단에 **"준비됨(Ready)"**이 표시되며, 웹 콘솔의 **플릿(Fleet)** 화면에 즉시 나타납니다. 온라인 상태의 디바이스에서 **연결 (웹)**을 클릭하면 브라우저에서 바로 종단간 암호화 원격 데스크톱 세션을 열 수 있습니다.

모바일 클라이언트, 클라이언트 로그인, 주소록 동기화 및 접근 허용 정책에 대해서는 [guides/client-setup.md](../guides/client-setup.md)를 참고하세요.

---

## 네트워크 포트 및 방화벽

| 포트 | 프로토콜 | 노출 범위 | 용도 |
|---|---|---|---|
| `21114` | TCP | Caddy/Nginx 뒤의 루프백(`127.0.0.1`) | HTTP API, 내장 웹 콘솔, 관리자 SSE(`/admin/api/events`), 브라우저 WebClient WebSocket(`/ws/id`, `/ws/relay`). |
| `21115` | TCP | 공개(Public) | RustDesk NAT 유형 테스트 및 온라인 상태 비트맵. |
| `21116` | TCP / UDP | 공개(Public) | RustDesk 랑데부 시그널링(`hbbs`), 피어 등록, 홀 펀칭, WebRTC ICE 중계 및 내장 RFC 5389 STUN(`:21116/udp`). |
| `21117` | TCP | 공개(Public) | RustDesk 암호화 TCP 릴레이(`hbbr`). |
| `9090` | TCP | 루프백(`127.0.0.1`) | 선택적 내부 Prometheus `/metrics` 리스너(`CINDER_DISABLE_METRICS=true`로 비활성화). |

헬스 체크 엔드포인트: `GET /healthz`(프로세스 활성 상태) 및 `GET /readyz`(데이터베이스 및 런타임 준비 상태).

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
| `crates/cinderdesk` | 단일 바이너리 CLI 진입점(`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) 및 단계별 그레이스풀 셧다운 오케스트레이터. |
| `web/` | 컴파일 시 `cinder-api`에 정적으로 내장되는 React 19 + TypeScript + Vite SPA 콘솔 및 지연 로딩 WebClient. |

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
| `CINDER_DATA_DIR` | `.` | `id_ed25519`, `master.key` 및 기본 SQLite 데이터베이스를 저장하는 디렉터리. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | SQLite 파일 URL 또는 PostgreSQL 연결 URI(`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(미설정)* | 릴레이 엔드포인트(`<host>:21117`) 및 클라이언트 설정 가이드에 안내되는 공개 호스트명/IP. |
| `CINDER_PUBLIC_WEB_URL` | *(미설정)* | 웹 콘솔의 공개 `https://` 기본 URL(**OIDC SSO 콜백** 및 WebClient Origin 검증에 필수). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | 쉼표로 구분된 허용 릴레이 `host:port` 엔드포인트 목록. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | 모든 RustDesk 피어 연결이 강제로 릴레이 서버를 거치도록 설정. |
| `CINDER_STUN_MODE` | `builtin` | `:21116/udp` 내장 RFC 5389 STUN 모드: `builtin`(기본값, 제3자 트래픽 없음), `disabled`, `custom`. |
| `CINDER_ICE_SERVERS` | *(미설정)* | 쉼표로 구분된 사용자 지정 STUN/TURN URL(`CINDER_STUN_MODE=custom` 시 필수, `builtin` 모드에서는 선택적 TURN 추가용). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | 가장 오른쪽의 신뢰할 수 없는(rightmost-untrusted) `X-Forwarded-For` 및 `X-Forwarded-Proto` 해석 시 신뢰할 리버스 프록시 IP 또는 CIDR 목록(쉼표 구분). |
| `CINDER_BIND_IP` | `0.0.0.0` | RustDesk 네이티브 포트(`21115`/`21116`/`21117`) 바인딩 주소. |
| `CINDER_API_BIND_IP` | `127.0.0.1` | HTTP/WS API(`21114`) 바인딩 주소. |
| `CINDER_MASTER_KEY` | *(자동 생성 파일)* | `<data-dir>/master.key`를 재정의하는 Hex/base64 형식의 32바이트 마스터 암호화 키. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | 내부 Prometheus `/metrics` 리스너(`CINDER_DISABLE_METRICS=true`로 비활성화, 선택적으로 `CINDER_METRICS_TOKEN`으로 보호). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(미설정)* | `users` 테이블이 비어 있을 때 한 번만 적용되는 초기 관리자 계정 정보. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(미설정)* | 기업용 OIDC SSO 환경에서 사설/루프백 IP로 해석되는 것을 허용할 내부 IdP 호스트명 목록(쉼표 구분). |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | 일반 HTTP에서 `Secure` 플래그가 없는 관리자 리프레시 쿠키를 허용하는 긴급 LAN/개발 전용 옵션(공용 인터넷 환경에서는 절대 활성화 금지). |

전체 CLI 하위 명령, 백업/복원 절차, `hbbs` 마이그레이션 및 PostgreSQL HA 장애 조치에 대한 자세한 내용은 [guides/operations-and-ha.md](../guides/operations-and-ha.md)를 참고하세요.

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
