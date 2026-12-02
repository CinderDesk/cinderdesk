<div align="center">

# 🔥 CinderDesk

**Servidor RustDesk (`hbbs` + `hbbr`) em Rust puro em um único binário, plano de controle corporativo e console integrado de Área de Trabalho Remota no navegador sem plugins.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![RustDesk Protocol](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#visão-geral)
[![Languages](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#internacionalização-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <strong>Português (Brasil)</strong>
</p>

</div>

---

## Visão Geral

O **CinderDesk** combina um servidor de sinalização e relay RustDesk compatível em nível de protocolo (`1.4.1+ / 1.5.x`) com uma API HTTP/WebSocket nativa em Rust, plano de controle com RBAC/ACL e um console SPA em React 19 + Área de Trabalho Remota no navegador via WebCodecs embutidos estaticamente — tudo compilado em **um único binário sem dependências de runtime**.

### Principais Destaques

- **Binário Único, Zero Dependências de Runtime**: sinalização em Rust (`:21115`/`:21116`), relay TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) e interface React 19 embutida estaticamente em um único binário estático de ~15 MB.
- **Área de Trabalho Remota Integrada no Navegador (WebClient)**:
  - Acesso remoto sem plugins diretamente no Chrome/Edge 120+, Firefox 130+ e Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - Sessões com criptografia de ponta a ponta (E2EE) entre navegador ↔ host via `/ws/id` e `/ws/relay`, usando RustDesk KeyExchange v0/v1.
  - Popovers flutuantes e discretos de **Opções** e **Área de Transferência**: inversão da roda do mouse (rolagem natural), velocidade da rolagem (`0.5×–2×`), troca de Ctrl/Cmd, qualidade de imagem (`Low`/`Balanced`/`Best`), FPS máximo (`Auto`/`30`/`60`), codec de vídeo preferido (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), alternância do cursor remoto, bloqueio ao desconectar, bloqueio de entrada remota, modo de privacidade, atualização de tela e bloqueio da tela remota.
- **Console Web e WebClient em 10 Idiomas (i18n sob demanda)**:
  - Suporte nativo para **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский e Português (Brasil)** com detecção automática de idioma do navegador e sem inflar o bundle inicial.
- **Controle de Acesso e Identidade Corporativos**:
  - Três modos de admissão (`open`, `authenticated_only`, `strict_acl`), grupos de usuários, grupos de dispositivos, ACLs `ro`/`rw`/`full` e catálogos de endereços RustDesk pessoais e compartilhados.
  - Contas locais com políticas configuráveis de senha Unicode, **2FA TOTP RFC 6238** + códigos de recuperação de uso único e **OIDC Single Sign-On (PKCE S256)** com provisionamento JIT.
- **Frota em Tempo Real e Logs de Auditoria Unificados**:
  - Fluxo SSE de presença em tempo real, monitor de sessões de relay ativas com desconexão imediata e logs de auditoria de conexão/arquivos/segurança centrados em sessões, com atribuição de transporte (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) e exportação em CSV/JSON.
- **Motor de Armazenamento Duplo e Alta Disponibilidade (HA)**:
  - **SQLite** embutido (modo WAL, sem serviços externos) para implantações de nó único, ou **PostgreSQL 16+** com trava consultiva de liderança para failover ativo-passivo (active-standby) em alta disponibilidade.
- **Criptografia Reforçada**:
  - Implementação em Rust puro compatível com libsodium usando `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zero avisos `RUSTSEC`, zero exceções) e envelope AEAD para segredos com `master.key`.

---

## Arquitetura do Workspace

| Crate / Diretório | Responsabilidade |
|---|---|
| `crates/cinder-proto` | Definições protobuf upstream do protocolo RustDesk (`prost`), codecs de enquadramento e criptografia em Rust puro compatível com libsodium (`id_ed25519` / KeyExchange v0 e v1). |
| `crates/cinder-core` | Configuração compartilhada, modelos de domínio, máquina de estados em memória `RuntimeHub` para presença/intenções/sessões, envelope AEAD de segredos (`master.key`) e primitivas de admissão/autenticação. |
| `crates/cinder-store` | Abstração de armazenamento de motor duplo compatível com **SQLite** embutido (modo WAL) e **PostgreSQL 16+** (com trava consultiva de liderança para failover ativo-passivo). |
| `crates/cinder-signal` | `:21115` teste de NAT e bitmap de status online, `:21116` sinalização UDP/TCP, fixação de identidade de destino por conexão e mediação de candidatos ICE WebRTC. |
| `crates/cinder-relay` | `:21117` relay TCP bidirecional zero-copy com cotas de tickets, drenagem graciosa (graceful drain) e contabilização de bytes/auditoria de sessões. |
| `crates/cinder-api` | `:21114` API de cliente RustDesk (`/api/*`), API REST administrativa + SSE coalescido (`/admin/api/*`), pontes WebSocket do WebClient no navegador (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, `/metrics` interno opcional para Prometheus e entrega da SPA via `rust-embed`. |
| `crates/cinderdesk` | Ponto de entrada CLI de binário único (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) e orquestrador de encerramento gracioso em fases. |
| `web/` | Console SPA em React 19 + TypeScript + Vite e WebClient carregado sob demanda, embutidos estaticamente em `cinder-api` em tempo de compilação. |

---

## Início Rápido

### Opção 1: Docker Compose (SQLite, nó único)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- Por padrão, a porta `21114` escuta em `127.0.0.1:21114` para exposição atrás de um proxy reverso TLS (Caddy/Nginx).
- As variáveis `CINDER_BOOTSTRAP_ADMIN_*` são executadas **uma única vez** quando a tabela `users` está vazia. Para criar usuários manualmente a qualquer momento:

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Opção 2: Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### Opção 3: Compilar e Executar a partir do Código-Fonte

**Pré-requisitos**: toolchain Rust stable, `protoc` (compilador Protocol Buffers), Node.js 22+ e `pnpm`.

```bash
# 1. Compilar os assets do console web embutido (necessário antes de compilar `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compilar o binário único de release
cargo build --release --bin cinderdesk

# 3. Executar diagnósticos prévios e iniciar o servidor (SQLite padrão em ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

Para implantações com systemd, consulte [deploy/cinderdesk.service](../deploy/cinderdesk.service).

---

## Portas de Rede e WebClient no Navegador (HTTPS / WSS)

| Porta | Protocolo | Finalidade |
|---|---|---|
| `21114` | TCP | API HTTP, Console Web embutido, SSE administrativo (`/admin/api/events`) e WebSockets do WebClient no navegador (`/ws/id`, `/ws/relay`). Coloque atrás de um proxy reverso TLS e configure `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | Teste de tipo de NAT do RustDesk e bitmap de status online. |
| `21116` | TCP / UDP | Sinalização de rendezvous do RustDesk (`hbbs`), registro, NAT punch-hole e mediação WebRTC ICE. |
| `21117` | TCP | Relay do RustDesk (`hbbr`). |

Verificações de integridade: `GET /healthz` (disponibilidade do processo) e `GET /readyz` (prontidão do armazenamento).

### Requisitos do WebClient no Navegador e Proxy Reverso

- **Requisito de TLS**: logins em produção e upgrades de WebSocket do WebClient exigem HTTPS/WSS (`X-Forwarded-Proto: https` enviado por um par correspondente a `CINDER_TRUSTED_PROXIES`, ou loopback `127.0.0.1`/`::1` para avaliação local).
- **Modelos de Proxy Reverso**: configurações prontas para uso com cabeçalhos de WebSocket Upgrade, streaming SSE sem buffer e timeouts ociosos de 1 hora estão disponíveis em [deploy/nginx.conf.example](../deploy/nginx.conf.example) e [deploy/Caddyfile.example](../deploy/Caddyfile.example).
- **Requisitos do Navegador**: Chrome/Edge 120+, Safari 17.4+ ou Firefox 130+ com WebCodecs `VideoDecoder` e `OffscreenCanvas` habilitados.
- **Nota de Transporte**: as sessões do WebClient no navegador tunelam quadros RustDesk com criptografia de ponta a ponta via `/ws/relay`, funcionando de forma confiável através de firewalls corporativos e com todos os hosts RustDesk `1.4.1+ / 1.5.x` sem restrições de sockets nativos do navegador.

---

## Internacionalização (i18n)

O Console Web, o fluxo de login e o Cliente de Área de Trabalho Remota no Navegador do CinderDesk oferecem suporte nativo a **10 idiomas**:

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

Todos os pacotes de idioma da interface (exceto inglês) são divididos dinamicamente e carregados sob demanda, mantendo o orçamento rigoroso de `< 150 KiB` (gzip) para o bundle JS inicial.

---

## Referência de Variáveis de Ambiente

| Variável | Padrão | Descrição |
|---|---|---|
| `CINDER_DATA_DIR` | `./data` | Diretório que armazena `id_ed25519`, `master.key` e o banco SQLite padrão. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL do arquivo SQLite ou URI de conexão PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(não definida)* | Hostname/IP público anunciado para os endpoints de relay (`<host>:21117`) e para o guia de configuração de clientes. |
| `CINDER_PUBLIC_WEB_URL` | *(não definida)* | URL base pública `https://` do Console Web (**obrigatória para callbacks OIDC SSO** e verificações de origem do WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Lista separada por vírgulas de endpoints de relay `host:port` permitidos. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Lista separada por vírgulas de IPs ou CIDRs de proxies reversos confiáveis para resolução do `X-Forwarded-For` não confiável mais à direita e de `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Endereço de escuta para as portas nativas do RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Endereço de escuta para a API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(arquivo gerado automaticamente)* | Chave mestra de criptografia de 32 bytes em hex/base64 que sobrescreve `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Listener interno de Prometheus `/metrics` (defina `CINDER_DISABLE_METRICS=true` para desativar; combine com `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(não definida)* | Credenciais administrativas de bootstrap de uso único aplicadas apenas quando a tabela `users` está vazia. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Recurso de emergência apenas para LAN/desenvolvimento que permite cookies de atualização administrativos sem o atributo `Secure` sobre HTTP puro (nunca habilite na internet pública). |

---

## Operações, Migração e Recuperação de Desastres

### Importação de Dados SQLite Existentes do `hbbs`

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Backup e Restauração (Chaves Críticas + Banco de Dados)

Faça sempre backup **tanto** do banco de dados **quanto** do material criptográfico dentro de `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** — par de chaves de identidade do servidor em que os clientes RustDesk confiam.
2. **`master.key`** (ou `CINDER_MASTER_KEY`) — chave de envelope AEAD que criptografa senhas de catálogo de endereços e segredos armazenados.
3. **Banco de Dados**:
   - **SQLite**: backup online via `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL**: `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` e restauração via `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Verifique a integridade antes de liberar o tráfego:

```bash
# Verificação de restauração SQLite
cinderdesk doctor --data-dir /data --skip-port-checks

# Verificação de restauração PostgreSQL
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### Failover Ativo-Passivo no PostgreSQL

No modo PostgreSQL, o CinderDesk adquire na inicialização uma trava consultiva de liderança com escopo de sessão (`PG_LEADER_LOCK_KEY`). Se o nó primário perder a sessão da trava, ele entra em encerramento fail-closed dentro de um orçamento limitado de drenagem, enquanto um nó standby que compartilha `CINDER_DATABASE_URL`, `id_ed25519` e `master.key` assume de forma transparente.

### Atualização de `v0.5.0` para `v1.0.0` e Rollback

1. **Faça backup antes de atualizar**: gere um snapshot do banco de dados junto com `id_ed25519` e `master.key`.
2. **Ordem de atualização em HA PostgreSQL**: pare ou atualize **primeiro** todos os nós **standby** para `v1.0.0`, e depois atualize e inicie o nó **primário** para que as migrações `0005`–`0006` sejam executadas de forma limpa.
3. **Migração offline opcional de códigos de recuperação TOTP**: execute `cinderdesk migrate-recovery-codes --data-dir /data` (ou permita a migração sob demanda no próximo resgate).
4. **Rollback suportado**: restaure o backup do banco de dados anterior à atualização junto com `id_ed25519` e `master.key`.

---

## Desenvolvimento e Verificação

```bash
# Verificação de tipos do frontend, lint, testes unitários/componentes/i18n, build de produção e verificação de orçamento do bundle
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Formatação Rust, clippy estrito e suíte completa de testes (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Opcional: incluir suítes reais de conformidade de motor duplo PostgreSQL 16, ACL, sinalização e failover HA
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## Licença

Licenciado sob a [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE).
