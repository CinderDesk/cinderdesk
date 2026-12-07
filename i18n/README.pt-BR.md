<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**Servidor RustDesk (`hbbs` + `hbbr`) em Rust puro em um único binário, plano de controle corporativo e console integrado de Área de Trabalho Remota no navegador sem plugins.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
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

<p>
  <a href="#início-rápido">Início Rápido</a> •
  <a href="#documentação">Documentação</a> •
  <a href="#portas-de-rede-e-firewall">Portas e Firewall</a> •
  <a href="#conectando-seu-primeiro-cliente-rustdesk">Configuração do Cliente</a> •
  <a href="#referência-de-variáveis-de-ambiente">Configuração</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="Visão geral do Console Web CinderDesk" width="100%" />
</picture>

</div>

---

## Visão Geral

O **CinderDesk** combina um servidor de sinalização e relay RustDesk compatível em nível de protocolo (`1.4.1+` / `1.5.x`) com uma API HTTP/WebSocket nativa em Rust, plano de controle corporativo com RBAC/ACL e um Console Web em React 19 + Área de Trabalho Remota no navegador via WebCodecs embutidos estaticamente — tudo compilado em **um único binário sem dependências de runtime**.

### Principais Destaques

- **Binário Único, Zero Dependências de Runtime**: sinalização em Rust (`:21115`/`:21116`), STUN RFC 5389 embutido (`:21116/udp`), relay TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) e interface React 19 embutida estaticamente em um único binário estático de ~15 MB — publicado como imagens multiarquitetura (`linux/amd64`, `linux/arm64`) no **Docker Hub** (`cinderdesk/cinderdesk`) e no **GHCR** (`ghcr.io/cinderdesk/cinderdesk`), além de binários estáticos pré-compilados no GitHub Releases.
- **Área de Trabalho Remota Integrada no Navegador (WebClient)**:
  - Acesso remoto sem plugins diretamente no Chrome/Edge 120+, Firefox 130+ e Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **WebRTC DataChannel P2P Direto + Fallback Transparente para `/ws/relay`**: hole-punching P2P automático com hosts RustDesk `1.5.x` usando o servidor STUN embutido e fixação de impressão digital DTLS (DTLS fingerprint pinning), fallback automático para `/ws/relay` em hosts `1.4.x` ou NATs simétricos, criptografia de ponta a ponta (E2EE) com KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305) e um **Selo de Transporte** ao vivo (`WebRTC Direct` / `Relay`) + telemetria de RTT/FPS/codec na barra de ferramentas.
  - **Entrada Nativa Completa de IME / CJK e Senhas Salvas Criptografadas**: a composição IME nativa do navegador (`compositionend` / Unicode `KeyEvent::chr`) funciona perfeitamente em alvos macOS, Windows e Linux; a opção **Lembrar Senha** por usuário e por dispositivo é criptografada em repouso com AES-256-GCM (`master.key`).
  - Popovers flutuantes e discretos de **Opções** e **Área de Transferência**: inversão da roda do mouse (rolagem natural), velocidade da rolagem (`0.5×–2×`), troca de Ctrl/Cmd, qualidade de imagem (`Low`/`Balanced`/`Best`), FPS máximo (`Auto`/`30`/`60`), codec de vídeo preferido (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), seletor de múltiplos monitores, alternância do cursor remoto, bloqueio ao desconectar, bloqueio de entrada remota, modo de privacidade, atualização de tela e bloqueio da tela remota.
- **Console Web e WebClient em 10 Idiomas (i18n sob demanda)**:
  - Suporte nativo para **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский e Português (Brasil)** com detecção automática de idioma do navegador e sem inflar o bundle inicial.
- **Controle de Acesso e Identidade Corporativos**:
  - Três modos de admissão (`open`, `authenticated_only`, `strict_acl`), grupos de usuários, grupos de dispositivos, ACLs `ro`/`rw`/`full` e catálogos de endereços RustDesk pessoais e compartilhados.
  - Contas locais com políticas configuráveis de senha Unicode, **2FA TOTP RFC 6238** + códigos de recuperação de uso único e **OIDC Single Sign-On (PKCE S256)** com provisionamento JIT.
- **Frota em Tempo Real e Logs de Auditoria Precisos**:
  - Fluxo SSE de presença em tempo real, monitor de sessões de relay ativas com desconexão imediata e logs de auditoria de conexão/arquivos/segurança centrados em sessões, com atribuição de WebRTC e Relay do WebClient verificada pelo servidor, enriquecimento ao vivo do transporte ativo (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), encerramento automático de sessões obsoletas/zumbis e exportação em CSV/JSON.
- **Motor de Armazenamento Duplo e Alta Disponibilidade (HA)**:
  - **SQLite** embutido (modo WAL, sem serviços externos) para implantações de nó único, ou **PostgreSQL 16+** com trava consultiva de liderança para failover ativo-passivo (active-standby) em alta disponibilidade.
- **Criptografia Reforçada**:
  - Implementação em Rust puro compatível com libsodium usando `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zero avisos `RUSTSEC`) e envelope AEAD para segredos com `master.key`.

---

## Documentação

| Guia | O que você vai aprender |
|---|---|
| **[Guia de Implantação em Produção](../guides/deployment.md)** | Docker Compose (SQLite e PostgreSQL 16), Linux bare-metal + `systemd`, compilação a partir do código-fonte, regras de firewall e proxies reversos HTTPS com Caddy/Nginx. |
| **[Guia de Configuração de Clientes RustDesk](../guides/client-setup.md)** | Configuração de clientes RustDesk no Windows, macOS, Linux, iOS e Android, obtenção da sua Chave Pública, login e sincronização de catálogos de endereços. |
| **[Guia do WebClient no Navegador](../guides/webclient.md)** | Compatibilidade de navegadores, arquitetura E2EE e WebRTC P2P + fallback `/ws/relay`, entrada IME nativa, senhas salvas criptografadas e controles flutuantes de Opções e Área de Transferência. |
| **[Controle de Acesso, OIDC SSO e Segurança](../guides/sso-and-security.md)** | Modos de admissão, regras de RBAC/ACL, URLs de callback OIDC SSO e exemplos de IdP (Authentik, Keycloak, Entra ID, Google), 2FA TOTP e recuperação via CLI. |
| **[Guia de Operações, Migração e HA](../guides/operations-and-ha.md)** | Referência completa de CLI e variáveis de ambiente, migração a partir do `hbbs`, backup/restauração, HA ativo-passivo com PostgreSQL e métricas Prometheus. |
| **[Solução de Problemas e FAQ](../guides/troubleshooting.md)** | Diagnóstico de incompatibilidade de chaves, erros de cookie/WebSocket em proxy reverso, comportamento de relay vs. P2P direto e diagnósticos com `cinderdesk doctor`. |

---

## Início Rápido

Siga este guia passo a passo para sair de um servidor Linux novo até uma instância CinderDesk com HTTPS ativo e seu primeiro dispositivo RustDesk conectado em menos de 5 minutos.

### Antes de Começar

1. **Registro DNS**: aponte um nome de domínio (por exemplo, `rd.example.com`) para o endereço IPv4 público (e IPv6 opcional) do seu servidor.
2. **Regras de Firewall**: libere as seguintes portas de entrada no seu servidor ou grupo de segurança em nuvem:
   - `80/tcp`, `443/tcp` — proxy reverso TLS (Caddy ou Nginx) para o Console Web, API de clientes e WebClient no navegador (`HTTPS`/`WSS`).
   - `21115/tcp` — teste de NAT do RustDesk e bitmap de status online.
   - `21116/tcp` **e** `21116/udp` — sinalização de rendezvous do RustDesk (`hbbs`) e hole-punching.
   - `21117/tcp` — relay criptografado do RustDesk (`hbbr`).
   - *(Mantenha a porta `21114/tcp` vinculada a `127.0.0.1` para que apenas o seu proxy reverso TLS local possa acessá-la.)*

---

### Método A: Docker Compose (Recomendado — Nó Único com SQLite)

Imagens distroless oficiais multiarquitetura (`linux/amd64` + `linux/arm64`) são publicadas tanto no **Docker Hub** (`cinderdesk/cinderdesk:latest`) quanto no **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`).

#### Passo 1: Clone o repositório e crie seu arquivo `.env`

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Domínio público ou IP que os clientes RustDesk usam para ID/Relay (:21116/:21117)
CINDER_PUBLIC_HOST=rd.example.com

# URL pública HTTPS do Console Web (obrigatória para OIDC SSO e verificações de Origin do WebClient)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Conta administrativa inicial de uso único (aplicada APENAS uma vez quando a tabela users está vazia)
# Deve ter pelo menos 12 caracteres com classes de caracteres variadas
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Opcional: baixar a imagem do GHCR em vez do Docker Hub
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Passo 2: Baixe a imagem e inicie o CinderDesk

```bash
# Baixa a imagem oficial multiarquitetura do Docker Hub (adicione `--build` para compilar localmente a partir do código-fonte)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Prefere PostgreSQL 16 em vez de SQLite?** Adicione `POSTGRES_PASSWORD=<strong-db-secret>` ao `deploy/.env` e sobreponha o arquivo compose do Postgres:
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **Prefere um comando rápido sem clonar o repositório?** Execute `docker pull cinderdesk/cinderdesk:latest` (veja [guides/deployment.md](../guides/deployment.md) para o trecho `docker run` avulso).

#### Passo 3: Verifique a integridade e obtenha a Chave Pública do Servidor

```bash
# 1. Confirme que o CinderDesk está pronto (deve retornar {"status":"ready"})
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Exiba a Chave Pública do servidor RustDesk (você vai colar esse valor nos clientes RustDesk)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Passo 4: Proteja a porta `21114` com HTTPS (Caddy — TLS automático via Let's Encrypt)

Logins em produção e conexões do WebClient no navegador exigem HTTPS/WSS. Usar o [Caddy](https://caddyserver.com/) leva apenas 5 linhas (veja [deploy/Caddyfile.example](../deploy/Caddyfile.example) ou [deploy/nginx.conf.example](../deploy/nginx.conf.example) para Nginx):

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Recarregue o Caddy e verifique o HTTPS de ponta a ponta:

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Passo 5: Faça login no Console Web

1. Abra `https://rd.example.com` no navegador e entre com `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`.
2. Altere o idioma da interface a qualquer momento pelo menu do globo no canto superior direito (10 idiomas suportados).
3. *(Opcional)* Remova `CINDER_BOOTSTRAP_ADMIN_PASSWORD` de `deploy/.env` após o primeiro login. Para criar usuários manualmente a qualquer momento dentro do contêiner distroless (passe senhas via `--password-stdin` para evitar eco no TTY):

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Método B: Binário Único + `systemd` (Linux Bare-Metal)

Se você preferir executar o CinderDesk nativamente sem Docker:

#### Opção B1 — Baixar um binário pré-compilado de release (mais rápido)

Baixe o arquivo tar.gz do binário estático (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` ou `aarch64-apple-darwin`) e o `SHA256SUMS.txt` em [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest):

```bash
# Exemplo para Linux x86_64 (substitua v1.1.1 pela tag de release mais recente)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Opção B2 — Compilar a partir do código-fonte

**Pré-requisitos**: toolchain Rust stable, `protoc` (compilador Protocol Buffers), Node.js 22+ e `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Compilar o Console Web em React embutido (obrigatório antes de compilar `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compilar o binário único de release
cargo build --release --locked --bin cinderdesk

# 3. Instalar o binário e criar usuário de serviço + diretório de dados
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Crie `/etc/cinderdesk/cinderdesk.env`:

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

Inicialize as chaves, crie seu primeiro administrador, execute os diagnósticos e inicie o `systemd`:

```bash
# Gerar par de chaves do servidor e exibir a Chave Pública
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Criar conta administrativa inicial (solicita a senha oculta interativamente)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Validar chaves, banco de dados e portas antes de iniciar
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Instalar e iniciar a unidade systemd
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

Em seguida, configure o Caddy ou Nginx conforme mostrado no [Passo 4](#passo-4-proteja-a-porta-21114-com-https-caddy--tls-automático-via-lets-encrypt) (ou consulte [guides/deployment.md](../guides/deployment.md) para detalhes completos).

---

### Avaliação Local (Somente Loopback, sem Proxy TLS)

Para um teste rápido local na sua própria máquina (HTTP permitido em `127.0.0.1` / `localhost`):

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Depois abra `http://127.0.0.1:21114`.

---

## Conectando seu Primeiro Cliente RustDesk

Com o CinderDesk em execução, abra a página **Guia de Configuração (Setup Guide)** no Console Web (`https://rd.example.com`) — ela exibe todos os parâmetros exatos do seu servidor com botões de cópia em um clique.

Como alternativa, preencha manualmente estes quatro campos em **RustDesk → Configurações → Rede → Servidor ID/Relay**:

| Campo do Cliente RustDesk | Valor |
|---|---|
| **Servidor ID** | `rd.example.com` *(usa a porta `21116` por padrão)* |
| **Servidor Relay** | `rd.example.com` *(usa a porta `21117` por padrão)* |
| **Servidor API** | `https://rd.example.com` |
| **Chave (Key)** | Saída de `cinderdesk keygen --data-dir /data` *(ou `<data-dir>/id_ed25519.pub`)* |

Após salvar, o cliente RustDesk exibirá **"Pronto" (Ready)** na parte inferior e aparecerá imediatamente na visualização **Frota (Fleet)** do Console Web. Clique em **Conectar (Web)** em qualquer dispositivo online para abrir uma sessão de área de trabalho remota com criptografia de ponta a ponta diretamente no navegador.

Para clientes móveis, login no cliente, sincronização de catálogo de endereços e políticas de admissão, consulte [guides/client-setup.md](../guides/client-setup.md).

---

## Portas de Rede e Firewall

| Porta | Protocolo | Exposição | Finalidade |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) atrás do Caddy/Nginx | API HTTP, Console Web embutido, SSE administrativo (`/admin/api/events`) e WebSockets do WebClient no navegador (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Pública | Teste de tipo de NAT do RustDesk e bitmap de status online. |
| `21116` | TCP / UDP | Pública | Sinalização de rendezvous do RustDesk (`hbbs`), registro de pares, hole-punching, mediação WebRTC ICE e STUN RFC 5389 embutido (`:21116/udp`). |
| `21117` | TCP | Pública | Relay TCP criptografado do RustDesk (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Listener interno opcional de Prometheus `/metrics` (desative com `CINDER_DISABLE_METRICS=true`). |

Endpoints de integridade: `GET /healthz` (disponibilidade do processo) e `GET /readyz` (prontidão do banco de dados e do runtime).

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
| `crates/cinderdesk` | Ponto de entrada CLI de binário único (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) e orquestrador de encerramento gracioso em fases. |
| `web/` | Console SPA em React 19 + TypeScript + Vite e WebClient carregado sob demanda, embutidos estaticamente em `cinder-api` em tempo de compilação. |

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
| `CINDER_DATA_DIR` | `.` | Diretório que armazena `id_ed25519`, `master.key` e o banco SQLite padrão. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL do arquivo SQLite ou URI de conexão PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(não definida)* | Hostname/IP público anunciado para os endpoints de relay (`<host>:21117`) e para o guia de configuração de clientes. |
| `CINDER_PUBLIC_WEB_URL` | *(não definida)* | URL base pública `https://` do Console Web (**obrigatória para callbacks OIDC SSO** e verificações de origem do WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Lista separada por vírgulas de endpoints de relay `host:port` permitidos. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Força todas as conexões entre pares RustDesk a passarem pelo servidor de relay. |
| `CINDER_STUN_MODE` | `builtin` | Modo STUN RFC 5389 integrado em `:21116/udp`: `builtin` (padrão, zero terceiros), `disabled` ou `custom`. |
| `CINDER_ICE_SERVERS` | *(não definido)* | URLs STUN/TURN personalizadas separadas por vírgula (obrigatório em `CINDER_STUN_MODE=custom`; complemento TURN opcional no modo `builtin`). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Lista separada por vírgulas de IPs ou CIDRs de proxies reversos confiáveis para resolução do `X-Forwarded-For` não confiável mais à direita e de `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Endereço de escuta para as portas nativas do RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Endereço de escuta para a API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(arquivo gerado automaticamente)* | Chave mestra de criptografia de 32 bytes em hex/base64 que sobrescreve `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Listener interno de Prometheus `/metrics` (desative com `CINDER_DISABLE_METRICS=true`; proteja opcionalmente com `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(não definida)* | Credenciais administrativas de bootstrap de uso único aplicadas apenas quando a tabela `users` está vazia. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(não definida)* | Lista separada por vírgulas de hostnames internos de IdP autorizados a resolver para IPs privados/loopback em OIDC SSO corporativo. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Recurso de emergência apenas para LAN/desenvolvimento que permite cookies de atualização administrativos sem o atributo `Secure` sobre HTTP puro (nunca habilite na internet pública). |

Para a lista completa de subcomandos CLI, procedimentos de backup/restauração, migração do `hbbs` e failover HA com PostgreSQL, consulte [guides/operations-and-ha.md](../guides/operations-and-ha.md).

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
