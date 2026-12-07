<div align="center">

<img src="../assets/brand/logo-256.png" alt="CinderDesk Logo" width="96" height="96" />

# CinderDesk

**Un serveur RustDesk (`hbbs` + `hbbr`) 100 % Rust en un seul binaire, un plan de contrôle d'entreprise et une console de bureau à distance intégrée sans plugin dans le navigateur.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CinderDesk/cinderdesk?color=orange)](https://github.com/CinderDesk/cinderdesk/releases/latest)
[![Docker Hub](https://img.shields.io/docker/v/cinderdesk/cinderdesk?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/cinderdesk/cinderdesk)
[![GHCR](https://img.shields.io/badge/GHCR-cinderdesk%2Fcinderdesk-blue?logo=github)](https://github.com/CinderDesk/cinderdesk/pkgs/container/cinderdesk)
[![Licence : AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-amber.svg)](../LICENSE)
[![Protocole RustDesk](https://img.shields.io/badge/RustDesk-1.4.1%2B%20%2F%201.5.x-orange.svg)](#aperçu)
[![Langues](https://img.shields.io/badge/i18n-10%20Languages-blue.svg)](#internationalisation-i18n)

<p>
  <a href="../README.md">English</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <strong>Français</strong> ·
  <a href="./README.es.md">Español</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ru.md">Русский</a> ·
  <a href="./README.pt-BR.md">Português (Brasil)</a>
</p>

<p>
  <a href="#démarrage-rapide">Démarrage rapide</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#ports-réseau-et-pare-feu">Ports &amp; Pare-feu</a> •
  <a href="#connecter-votre-premier-client-rustdesk">Configuration client</a> •
  <a href="#référence-des-variables-denvironnement">Configuration</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="../assets/screenshots/overview-light.png" />
  <img src="../assets/screenshots/overview-dark.png" alt="Vue d'ensemble de la console Web CinderDesk" width="100%" />
</picture>

</div>

---

## Aperçu

**CinderDesk** réunit un serveur de signalisation et de relais compatible au niveau protocole avec RustDesk (`1.4.1+` / `1.5.x`), une API HTTP/WebSocket native en Rust, un plan de contrôle d'entreprise RBAC/ACL et une console Web React 19 embarquée statiquement avec un client de bureau à distance navigateur WebCodecs — le tout compilé dans **un unique binaire sans dépendance d'exécution**.

### Points forts

- **Un seul binaire, zéro dépendance d'exécution** : signalisation Rust (`:21115`/`:21116`), STUN RFC 5389 intégré (`:21116/udp`), relais TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) et interface React 19 embarquée statiquement dans un unique binaire statique d'environ 15 Mo — publié sous forme d'images multi-architectures (`linux/amd64`, `linux/arm64`) sur **Docker Hub** (`cinderdesk/cinderdesk`) et **GHCR** (`ghcr.io/cinderdesk/cinderdesk`), ainsi que de binaires statiques précompilés sur GitHub Releases.
- **Bureau à distance intégré au navigateur (WebClient)** :
  - Accès au bureau à distance sans plugin directement dans Chrome/Edge 120+, Firefox 130+ et Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - **P2P direct via WebRTC DataChannel + bascule transparente vers `/ws/relay`** : hole-punching P2P automatique avec les hôtes RustDesk `1.5.x` grâce au serveur STUN intégré et à l'épinglage d'empreinte DTLS, repli automatique vers `/ws/relay` pour les hôtes `1.4.x` ou les NAT symétriques, chiffrement de bout en bout via KeyExchange v1 (`SignedId` + X25519 + XSalsa20-Poly1305) et **badge de transport** en direct (`WebRTC Direct` / `Relay`) avec télémétrie RTT/FPS/codec dans la barre d'outils.
  - **Saisie IME / CJK native complète et mots de passe enregistrés chiffrés** : la composition IME native du navigateur (`compositionend` / Unicode `KeyEvent::chr`) fonctionne de manière transparente sur les cibles macOS, Windows et Linux ; option **Mémoriser le mot de passe** par utilisateur et par appareil, chiffrée au repos avec AES-256-GCM (`master.key`).
  - Popovers flottants discrets **Options** et **Presse-papiers** : inversion de la molette (défilement naturel), vitesse de défilement (`0.5×–2×`), permutation Ctrl/Cmd, qualité d'image (`Low`/`Balanced`/`Best`), FPS max (`Auto`/`30`/`60`), codec vidéo préféré (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), sélecteur multi-écrans, affichage du curseur distant, verrouillage à la déconnexion, blocage des entrées distantes, mode confidentialité, actualisation de l'écran et verrouillage de l'écran distant.
- **Console Web et WebClient en 10 langues (i18n chargé à la demande)** :
  - Prise en charge native de **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский et Português (Brasil)** avec détection automatique de la langue du navigateur et sans alourdir le bundle initial.
- **Contrôle d'accès et gestion des identités d'entreprise** :
  - Trois modes d'admission (`open`, `authenticated_only`, `strict_acl`), groupes d'utilisateurs, groupes d'appareils, ACL `ro`/`rw`/`full` et carnets d'adresses RustDesk personnels ou partagés.
  - Comptes locaux avec politiques de mots de passe Unicode configurables, **2FA TOTP RFC 6238** + codes de récupération à usage unique et **SSO OIDC (PKCE S256)** avec provisionnement JIT.
- **Flotte en temps réel et journaux d'audit précis** :
  - Flux de présence SSE en direct, moniteur de sessions relais actives avec déconnexion immédiate (kick) et journaux d'audit centrés sur les sessions (connexions, fichiers, sécurité) intégrant l'attribution WebRTC et Relay du WebClient vérifiée côté serveur, l'enrichissement en direct du transport actif (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`), la clôture automatique des sessions inactives/zombies et l'export CSV/JSON.
- **Double moteur de stockage et bascule haute disponibilité (HA)** :
  - **SQLite** embarqué (mode WAL, aucun service externe) pour les déploiements sur un seul nœud, ou **PostgreSQL 16+** avec verrou consultatif de leader (advisory lock) pour une bascule actif-passif haute disponibilité.
- **Cryptographie durcie** :
  - Implémentation 100 % Rust compatible libsodium avec `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zéro avis `RUSTSEC`) et enveloppe de secrets AEAD `master.key`.

---

## Documentation

| Guide | Ce que vous allez apprendre |
|---|---|
| **[Guide de déploiement en production](../guides/deployment.md)** | Docker Compose (SQLite et PostgreSQL 16), Linux bare-metal + `systemd`, compilation depuis les sources, règles de pare-feu et reverse proxies HTTPS Caddy/Nginx. |
| **[Guide de configuration du client RustDesk](../guides/client-setup.md)** | Configurer les clients RustDesk Windows, macOS, Linux, iOS et Android, récupérer votre clé publique, vous connecter et synchroniser vos carnets d'adresses. |
| **[Guide du WebClient navigateur](../guides/webclient.md)** | Compatibilité des navigateurs, architecture E2EE et WebRTC P2P + repli `/ws/relay`, saisie IME native, mots de passe enregistrés chiffrés et commandes flottantes Options et Presse-papiers. |
| **[Contrôle d'accès, SSO OIDC et sécurité](../guides/sso-and-security.md)** | Modes d'admission, règles RBAC/ACL, URLs de callback SSO OIDC et exemples IdP (Authentik, Keycloak, Entra ID, Google), 2FA TOTP et récupération via CLI. |
| **[Exploitation, migration et haute disponibilité (HA)](../guides/operations-and-ha.md)** | Référence complète CLI et variables d'environnement, migration depuis `hbbs`, sauvegarde/restauration, HA actif-passif PostgreSQL et métriques Prometheus. |
| **[Dépannage et FAQ](../guides/troubleshooting.md)** | Diagnostiquer les incompatibilités de clés, les erreurs de cookies/WebSocket derrière un reverse proxy, le comportement relais vs P2P direct et les diagnostics `cinderdesk doctor`. |

---

## Démarrage rapide

Suivez ce guide étape par étape pour passer d'un serveur Linux vierge à une instance CinderDesk en HTTPS avec votre premier appareil RustDesk connecté en moins de 5 minutes.

### Avant de commencer

1. **Enregistrement DNS** : faites pointer un nom de domaine (par ex. `rd.example.com`) vers l'adresse IPv4 publique (et IPv6 facultative) de votre serveur.
2. **Règles de pare-feu** : ouvrez les ports entrants suivants sur votre serveur ou groupe de sécurité cloud :
   - `80/tcp`, `443/tcp` — reverse proxy TLS (Caddy ou Nginx) pour la console Web, l'API client et le WebClient navigateur (`HTTPS`/`WSS`).
   - `21115/tcp` — test NAT RustDesk et bitmap de statut en ligne.
   - `21116/tcp` **et** `21116/udp` — signalisation de rendez-vous RustDesk (`hbbs`) et hole-punching.
   - `21117/tcp` — relais chiffré RustDesk (`hbbr`).
   - *(Laissez `21114/tcp` lié à `127.0.0.1` afin que seul votre reverse proxy TLS local puisse l'atteindre.)*

---

### Méthode A : Docker Compose (Recommandé — nœud unique SQLite)

Des images distroless officielles multi-architectures (`linux/amd64` + `linux/arm64`) sont publiées à la fois sur **Docker Hub** (`cinderdesk/cinderdesk:latest`) et sur **GHCR** (`ghcr.io/cinderdesk/cinderdesk:latest`).

#### Étape 1 : Cloner le dépôt et créer votre fichier `.env`

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

cat <<'EOF' > deploy/.env
# Domaine ou IP publique utilisé par les clients RustDesk pour ID/Relais (:21116/:21117)
CINDER_PUBLIC_HOST=rd.example.com

# URL HTTPS publique de la console Web (requise pour le SSO OIDC et les vérifications Origin du WebClient)
CINDER_PUBLIC_WEB_URL=https://rd.example.com

# Compte administrateur initial à usage unique (appliqué UNE SEULE fois lorsque la table users est vide)
# Doit comporter au moins 12 caractères avec des classes de caractères variées
CINDER_BOOTSTRAP_ADMIN_USER=admin
CINDER_BOOTSTRAP_ADMIN_PASSWORD=ChangeMe-Strong-Pass-2026!

# Facultatif : télécharger depuis GHCR au lieu de Docker Hub
# CINDER_IMAGE=ghcr.io/cinderdesk/cinderdesk:latest
EOF
chmod 600 deploy/.env
```

#### Étape 2 : Télécharger et démarrer CinderDesk

```bash
# Télécharge l'image officielle multi-architectures depuis Docker Hub (ajoutez `--build` pour compiler localement depuis les sources)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
```

> **Vous préférez PostgreSQL 16 à SQLite ?** Ajoutez `POSTGRES_PASSWORD=<strong-db-secret>` dans `deploy/.env` et superposez le fichier Compose Postgres :
> ```bash
> docker compose --env-file deploy/.env \
>   -f deploy/docker-compose.yml \
>   -f deploy/docker-compose.postgres.yml up -d
> ```
>
> **Vous préférez une commande rapide sans cloner le dépôt ?** Exécutez `docker pull cinderdesk/cinderdesk:latest` (consultez [guides/deployment.md](../guides/deployment.md) pour la commande `docker run` autonome).

#### Étape 3 : Vérifier l'état de santé et récupérer la clé publique du serveur

```bash
# 1. Confirmer que CinderDesk est prêt (doit renvoyer {"status":"ready"})
curl -fsS http://127.0.0.1:21114/readyz && echo

# 2. Afficher la clé publique de votre serveur RustDesk (à coller dans vos clients RustDesk)
docker compose -f deploy/docker-compose.yml exec cinderdesk \
  cinderdesk keygen --data-dir /data
```

#### Étape 4 : Exposer le port `21114` en HTTPS (Caddy — TLS Let's Encrypt automatique)

Les connexions en production et le WebClient navigateur exigent HTTPS/WSS. Avec [Caddy](https://caddyserver.com/), 5 lignes suffisent (consultez [deploy/Caddyfile.example](../deploy/Caddyfile.example) ou [deploy/nginx.conf.example](../deploy/nginx.conf.example) pour Nginx) :

```caddyfile
rd.example.com {
    reverse_proxy 127.0.0.1:21114 {
        flush_interval -1
        header_up X-Forwarded-Proto https
    }
}
```

Rechargez Caddy, puis vérifiez HTTPS de bout en bout :

```bash
curl -fsS https://rd.example.com/readyz && echo
```

#### Étape 5 : Se connecter à la console Web

1. Ouvrez `https://rd.example.com` dans votre navigateur et connectez-vous avec `CINDER_BOOTSTRAP_ADMIN_USER` / `CINDER_BOOTSTRAP_ADMIN_PASSWORD`.
2. Changez la langue de l'interface à tout moment via le menu globe en haut à droite (10 langues prises en charge).
3. *(Facultatif)* Supprimez `CINDER_BOOTSTRAP_ADMIN_PASSWORD` de `deploy/.env` après votre première connexion. Pour créer manuellement des utilisateurs à tout moment dans le conteneur distroless (passez les mots de passe via `--password-stdin` pour éviter l'écho TTY) :

```bash
printf '%s\n' 'Strong-User-Pass-2026!' | \
  docker compose -f deploy/docker-compose.yml exec -T cinderdesk \
  cinderdesk user create --data-dir /data --username alice --role operator --password-stdin
```

---

### Méthode B : Binaire unique + `systemd` (Linux bare-metal)

Si vous préférez exécuter CinderDesk nativement sans Docker :

#### Option B1 — Télécharger un binaire précompilé (le plus rapide)

Téléchargez l'archive du binaire statique (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` ou `aarch64-apple-darwin`) ainsi que `SHA256SUMS.txt` depuis [GitHub Releases](https://github.com/CinderDesk/cinderdesk/releases/latest) :

```bash
# Exemple pour Linux x86_64 (remplacez v1.1.1 par le dernier tag de version)
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/CinderDesk/cinderdesk/releases/download/v1.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf cinderdesk-v1.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 cinderdesk /usr/local/bin/cinderdesk
```

#### Option B2 — Compiler depuis les sources

**Prérequis** : chaîne d'outils Rust stable, `protoc` (compilateur Protocol Buffers), Node.js 22+ et `pnpm`.

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

# 1. Compiler la console Web React embarquée (requis avant de compiler `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compiler le binaire release unique
cargo build --release --locked --bin cinderdesk

# 3. Installer le binaire et créer l'utilisateur de service ainsi que le répertoire de données
sudo install -m 0755 target/release/cinderdesk /usr/local/bin/cinderdesk
sudo useradd --system --home-dir /var/lib/cinderdesk --shell /usr/sbin/nologin cinderdesk || true
sudo install -d -o cinderdesk -g cinderdesk -m 0750 /var/lib/cinderdesk
sudo install -d -m 0755 /etc/cinderdesk
```

Créez `/etc/cinderdesk/cinderdesk.env` :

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

Initialisez les clés, créez votre premier administrateur, lancez le diagnostic et démarrez `systemd` :

```bash
# Générer la paire de clés du serveur et afficher la clé publique
sudo -u cinderdesk cinderdesk keygen --data-dir /var/lib/cinderdesk

# Créer le compte administrateur initial (demande le mot de passe masqué de manière interactive)
sudo -u cinderdesk cinderdesk user create --data-dir /var/lib/cinderdesk --username admin --role admin

# Valider les clés, la base de données et les ports avant le démarrage
sudo -u cinderdesk cinderdesk doctor --data-dir /var/lib/cinderdesk

# Installer et démarrer l'unité systemd
sudo cp deploy/cinderdesk.service /etc/systemd/system/cinderdesk.service
sudo systemctl daemon-reload
sudo systemctl enable --now cinderdesk
sudo systemctl status cinderdesk
```

Configurez ensuite Caddy ou Nginx comme indiqué à l'[Étape 4](#étape-4--exposer-le-port-21114-en-https-caddy--tls-lets-encrypt-automatique) (ou consultez [guides/deployment.md](../guides/deployment.md) pour tous les détails).

---

### Évaluation locale (loopback uniquement, sans proxy TLS)

Pour un test local rapide sur votre propre machine (HTTP autorisé sur `127.0.0.1` / `localhost`) :

```bash
mkdir -p ./data
./target/release/cinderdesk user create --data-dir ./data --username admin --role admin
./target/release/cinderdesk serve --data-dir ./data --public-host 127.0.0.1
```

Ouvrez ensuite `http://127.0.0.1:21114`.

---

## Connecter votre premier client RustDesk

Une fois CinderDesk démarré, ouvrez la page **Guide de configuration** (**Setup Guide**) dans la console Web (`https://rd.example.com`) — elle affiche tous vos paramètres serveur exacts avec des boutons de copie en un clic.

Vous pouvez également saisir ces quatre champs manuellement dans **RustDesk → Paramètres → Réseau → Serveur ID/Relais** :

| Champ du client RustDesk | Valeur |
|---|---|
| **Serveur ID** | `rd.example.com` *(port `21116` par défaut)* |
| **Serveur de relais** | `rd.example.com` *(port `21117` par défaut)* |
| **Serveur API** | `https://rd.example.com` |
| **Clé (Key)** | Sortie de `cinderdesk keygen --data-dir /data` *(ou `<data-dir>/id_ed25519.pub`)* |

Après l'enregistrement, le client RustDesk affiche **« Prêt »** (**« Ready »**) en bas et apparaît immédiatement dans la vue **Flotte** de votre console Web. Cliquez sur **Connecter (Web)** sur n'importe quel appareil en ligne pour ouvrir une session de bureau à distance chiffrée de bout en bout directement dans votre navigateur.

Pour les clients mobiles, l'authentification client, la synchronisation du carnet d'adresses et les politiques d'admission, consultez [guides/client-setup.md](../guides/client-setup.md).

---

## Ports réseau et pare-feu

| Port | Protocole | Exposition | Rôle |
|---|---|---|---|
| `21114` | TCP | Loopback (`127.0.0.1`) derrière Caddy/Nginx | API HTTP, console Web embarquée, SSE d'administration (`/admin/api/events`) et WebSockets du WebClient navigateur (`/ws/id`, `/ws/relay`). |
| `21115` | TCP | Public | Test de type NAT RustDesk et bitmap de statut en ligne. |
| `21116` | TCP / UDP | Public | Signalisation de rendez-vous RustDesk (`hbbs`), enregistrement des pairs, hole-punching, médiation ICE WebRTC et STUN RFC 5389 intégré (`:21116/udp`). |
| `21117` | TCP | Public | Relais TCP chiffré RustDesk (`hbbr`). |
| `9090` | TCP | Loopback (`127.0.0.1`) | Écouteur interne optionnel Prometheus `/metrics` (désactivable avec `CINDER_DISABLE_METRICS=true`). |

Points de terminaison de santé : `GET /healthz` (activité du processus) et `GET /readyz` (disponibilité de la base de données et du runtime).

---

## Architecture du workspace

| Crate / Répertoire | Responsabilité |
|---|---|
| `crates/cinder-proto` | Définitions protobuf RustDesk amont intégrées (`prost`), codecs tramés et cryptographie 100 % Rust compatible libsodium (`id_ed25519` / KeyExchange v0 & v1). |
| `crates/cinder-core` | Configuration partagée, modèles de domaine, machine à états en mémoire `RuntimeHub` (présence/intentions/sessions), enveloppe de secrets AEAD (`master.key`) et primitives d'admission/authentification. |
| `crates/cinder-store` | Abstraction de stockage double moteur prenant en charge **SQLite** embarqué (mode WAL) et **PostgreSQL 16+** (avec verrou consultatif de leader pour la bascule actif-passif). |
| `crates/cinder-signal` | `:21115` test NAT et bitmap de présence en ligne, `:21116` signalisation UDP/TCP, épinglage de l'identité cible par connexion et médiation des candidats ICE WebRTC. |
| `crates/cinder-relay` | `:21117` relais TCP bidirectionnel zero-copy avec quotas de tickets, drainage gracieux et comptabilisation des octets/audits par session. |
| `crates/cinder-api` | `:21114` API client RustDesk (`/api/*`), API REST d'administration + SSE agrégé (`/admin/api/*`), ponts WebSocket du WebClient navigateur (`/ws/id`, `/ws/relay`), `/healthz`, `/readyz`, point de terminaison Prometheus interne optionnel `/metrics` et diffusion de la SPA via `rust-embed`. |
| `crates/cinderdesk` | Point d'entrée CLI du binaire unique (`serve`, `doctor`, `keygen`, `migrate`, `user`, `import-hbbs`, `migrate-recovery-codes`) et orchestrateur d'arrêt gracieux par étapes. |
| `web/` | Console SPA React 19 + TypeScript + Vite et WebClient chargé à la demande, intégrés statiquement dans `cinder-api` à la compilation. |

---

## Internationalisation (i18n)

La console Web, le parcours de connexion et le client de bureau à distance navigateur de CinderDesk prennent nativement en charge **10 langues** :

| Code | Langue | README |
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

Tous les packs de langue non anglais de l'interface sont découpés dynamiquement (code-splitting) et chargés à la demande, afin de respecter un budget strict de `< 150 KiB` compressé (gzip) pour le bundle JS initial.

---

## Référence des variables d'environnement

| Variable | Valeur par défaut | Description |
|---|---|---|
| `CINDER_DATA_DIR` | `.` | Répertoire contenant `id_ed25519`, `master.key` et la base SQLite par défaut. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL de fichier SQLite ou URI de connexion PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(non défini)* | Nom d'hôte ou IP publique annoncé pour les points de terminaison relais (`<host>:21117`) et le guide de configuration client. |
| `CINDER_PUBLIC_WEB_URL` | *(non défini)* | URL publique `https://` de base de la console Web (**requise pour les callbacks SSO OIDC** et les vérifications d'origine du WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Liste séparée par des virgules des points de terminaison relais `host:port` autorisés. |
| `CINDER_ALWAYS_USE_RELAY` | `false` | Force toutes les connexions entre pairs RustDesk à transiter par le serveur de relais. |
| `CINDER_STUN_MODE` | `builtin` | Mode STUN RFC 5389 intégré sur `:21116/udp` : `builtin` (par défaut, zéro STUN tiers), `disabled` ou `custom`. |
| `CINDER_ICE_SERVERS` | *(non défini)* | URLs STUN/TURN personnalisées séparées par des virgules (requis si `CINDER_STUN_MODE=custom` ; ajout TURN optionnel en mode `builtin`). |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Adresses IP ou plages CIDR de reverse proxies de confiance séparées par des virgules pour l'analyse `X-Forwarded-For` (rightmost-untrusted) et `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Adresse d'écoute pour les ports natifs RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Adresse d'écoute pour l'API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(fichier généré automatiquement)* | Clé maître de chiffrement de 32 octets (hex/base64) remplaçant `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Écouteur interne Prometheus `/metrics` (désactivable avec `CINDER_DISABLE_METRICS=true` ; protégeable optionnellement avec `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(non défini)* | Identifiants administrateur d'amorçage appliqués une seule fois lorsque la table `users` est vide. |
| `CINDER_OIDC_ALLOW_PRIVATE_HOSTS` | *(non défini)* | Noms d'hôtes IdP internes séparés par des virgules autorisés à se résoudre vers des adresses IP privées/loopback pour le SSO OIDC en entreprise. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Option de secours réservée au réseau local/développement permettant les cookies de rafraîchissement admin sans attribut `Secure` en HTTP clair (ne jamais activer sur Internet). |

Pour la liste complète des sous-commandes CLI, les procédures de sauvegarde/restauration, la migration depuis `hbbs` et la bascule HA PostgreSQL, consultez [guides/operations-and-ha.md](../guides/operations-and-ha.md).

---

## Développement et vérification

```bash
# Vérification des types frontend, lint, tests unitaires/composants/i18n, build de production et contrôle du budget de bundle
pnpm --dir web typecheck
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
node scripts/check_web_bundle_budget.mjs

# Formatage Rust, clippy strict et suite de tests complète (SQLite)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Optionnel : inclure les suites réelles PostgreSQL 16 (conformité double moteur, ACL, signalisation et bascule HA)
CINDER_TEST_POSTGRES_URL="postgres://cinderdesk:password@127.0.0.1:5432/cinderdesk_test" \
cargo test --locked --workspace -- --nocapture
```

---

## Licence

Distribué sous licence [GNU Affero General Public License v3.0 (AGPL-3.0-only)](../LICENSE).
