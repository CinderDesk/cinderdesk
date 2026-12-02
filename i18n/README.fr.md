<div align="center">

# 🔥 CinderDesk

**Un serveur RustDesk (`hbbs` + `hbbr`) 100 % Rust en un seul binaire, un plan de contrôle d'entreprise et une console de bureau à distance intégrée sans plugin dans le navigateur.**

[![CI](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/CinderDesk/cinderdesk/actions/workflows/ci.yml)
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

</div>

---

## Aperçu

**CinderDesk** réunit un serveur de signalisation et de relais compatible au niveau protocole avec RustDesk (`1.4.1+ / 1.5.x`), une API HTTP/WebSocket native en Rust, un plan de contrôle RBAC/ACL et une console SPA React 19 embarquée statiquement avec un client de bureau à distance navigateur WebCodecs — le tout compilé dans **un unique binaire sans dépendance d'exécution**.

### Points forts

- **Un seul binaire, zéro dépendance d'exécution** : signalisation Rust (`:21115`/`:21116`), relais TCP zero-copy (`:21117`), API HTTP/SSE/WS (`:21114`) et interface React 19 embarquée statiquement dans un unique binaire statique d'environ 15 Mo.
- **Bureau à distance intégré au navigateur (WebClient)** :
  - Accès au bureau à distance sans plugin directement dans Chrome/Edge 120+, Firefox 130+ et Safari 17.4+ via **WebCodecs `VideoDecoder` + `OffscreenCanvas` + Web Worker**.
  - Sessions navigateur ↔ hôte chiffrées de bout en bout (E2EE) sur `/ws/id` et `/ws/relay` utilisant RustDesk KeyExchange v0/v1.
  - Popovers flottants discrets **Options** et **Presse-papiers** : inversion de la molette (défilement naturel), vitesse de défilement (`0.5×–2×`), permutation Ctrl/Cmd, qualité d'image (`Low`/`Balanced`/`Best`), FPS max (`Auto`/`30`/`60`), codec vidéo préféré (`VP9`/`H.264`/`AV1`/`VP8`/`H.265`), affichage du curseur distant, verrouillage à la déconnexion, blocage des entrées distantes, mode confidentialité, actualisation de l'écran et verrouillage de l'écran distant.
- **Console Web et WebClient en 10 langues (i18n chargé à la demande)** :
  - Prise en charge native de **English, 简体中文, 繁體中文, 日本語, Deutsch, Français, Español, 한국어, Русский et Português (Brasil)** avec détection automatique de la langue du navigateur et sans alourdir le bundle initial.
- **Contrôle d'accès et gestion des identités d'entreprise** :
  - Trois modes d'admission (`open`, `authenticated_only`, `strict_acl`), groupes d'utilisateurs, groupes d'appareils, ACL `ro`/`rw`/`full` et carnets d'adresses RustDesk personnels ou partagés.
  - Comptes locaux avec politiques de mots de passe Unicode configurables, **2FA TOTP RFC 6238** + codes de récupération à usage unique et **SSO OIDC (PKCE S256)** avec provisionnement JIT.
- **Flotte en temps réel et journaux d'audit unifiés** :
  - Flux de présence SSE en direct, moniteur de sessions relais actives avec déconnexion immédiate (kick) et journaux d'audit centrés sur les sessions (connexions, fichiers, sécurité) avec attribution du transport (`Direct P2P`, `WebRTC Direct`, `UDP/TCP/LAN Direct`, `Relay`) et export CSV/JSON.
- **Double moteur de stockage et bascule haute disponibilité (HA)** :
  - **SQLite** embarqué (mode WAL, aucun service externe) pour les déploiements sur un seul nœud, ou **PostgreSQL 16+** avec verrou consultatif de leader (advisory lock) pour une bascule actif-passif haute disponibilité.
- **Cryptographie durcie** :
  - Implémentation 100 % Rust compatible libsodium avec `ed25519-dalek 3.0` + `x25519-dalek 3.0` (`curve25519-dalek 5.x`) + `XSalsa20Poly1305` (zéro avis `RUSTSEC`, zéro dérogation) et enveloppe de secrets AEAD `master.key`.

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
| `crates/cinderdesk` | Point d'entrée CLI du binaire unique (`serve`, `doctor`, `user`, `import-hbbs`, `migrate-recovery-codes`) et orchestrateur d'arrêt gracieux par étapes. |
| `web/` | Console SPA React 19 + TypeScript + Vite et WebClient chargé à la demande, intégrés statiquement dans `cinder-api` à la compilation. |

---

## Démarrage rapide

### Option 1 : Docker Compose (SQLite, nœud unique)

```bash
git clone https://github.com/CinderDesk/cinderdesk.git
cd cinderdesk

CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml up -d --build
```

- Par défaut, le port `21114` écoute sur `127.0.0.1:21114` afin d'être exposé derrière un reverse proxy TLS (Caddy/Nginx).
- `CINDER_BOOTSTRAP_ADMIN_*` s'exécute **une seule fois** lorsque la table `users` est vide. Pour créer des utilisateurs manuellement à tout moment :

```bash
docker compose -f deploy/docker-compose.yml run --rm cinderdesk \
  user create --username admin --password '<strong-password>' --role admin
```

### Option 2 : Docker Compose (PostgreSQL 16)

```bash
POSTGRES_PASSWORD='<strong-db-secret>' \
CINDER_PUBLIC_HOST=rd.example.com \
CINDER_PUBLIC_WEB_URL=https://rd.example.com \
CINDER_BOOTSTRAP_ADMIN_USER=admin \
CINDER_BOOTSTRAP_ADMIN_PASSWORD='<strong-password>' \
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.postgres.yml up -d --build
```

### Option 3 : Compiler et exécuter depuis les sources

**Prérequis** : chaîne d'outils Rust stable, `protoc` (compilateur Protocol Buffers), Node.js 22+ et `pnpm`.

```bash
# 1. Compiler les ressources de la console Web embarquée (requis avant de compiler `cinder-api`)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Compiler le binaire release unique
cargo build --release --bin cinderdesk

# 3. Exécuter le diagnostic préalable et démarrer le serveur (SQLite par défaut dans ./data)
mkdir -p ./data
./target/release/cinderdesk doctor --data-dir ./data --skip-port-checks
./target/release/cinderdesk serve --data-dir ./data --public-host rd.example.com
```

Pour un déploiement avec systemd, consultez [deploy/cinderdesk.service](../deploy/cinderdesk.service).

---

## Ports réseau et WebClient navigateur (HTTPS / WSS)

| Port | Protocole | Rôle |
|---|---|---|
| `21114` | TCP | API HTTP, console Web embarquée, SSE d'administration (`/admin/api/events`) et WebSockets du WebClient navigateur (`/ws/id`, `/ws/relay`). Exposez ce port derrière un reverse proxy TLS et configurez `CINDER_TRUSTED_PROXIES`. |
| `21115` | TCP | Test de type NAT RustDesk et bitmap de statut en ligne. |
| `21116` | TCP / UDP | Signalisation de rendez-vous RustDesk (`hbbs`), enregistrement, hole-punching et médiation ICE WebRTC. |
| `21117` | TCP | Relais RustDesk (`hbbr`). |

Vérifications d'état : `GET /healthz` (activité du processus) et `GET /readyz` (disponibilité du stockage).

### Prérequis du WebClient navigateur et du reverse proxy

- **Exigence TLS** : les connexions en production et les upgrades WebSocket du WebClient requièrent HTTPS/WSS (`X-Forwarded-Proto: https` depuis un pair correspondant à `CINDER_TRUSTED_PROXIES`, ou loopback `127.0.0.1`/`::1` pour une évaluation locale).
- **Modèles de reverse proxy** : des configurations prêtes à l'emploi incluant les en-têtes WebSocket Upgrade, le streaming SSE sans mise en tampon et des délais d'inactivité d'une heure sont fournies dans [deploy/nginx.conf.example](../deploy/nginx.conf.example) et [deploy/Caddyfile.example](../deploy/Caddyfile.example).
- **Prérequis navigateur** : Chrome/Edge 120+, Safari 17.4+ ou Firefox 130+ avec WebCodecs `VideoDecoder` et `OffscreenCanvas` activés.
- **Note sur le transport** : les sessions du WebClient navigateur acheminent les trames RustDesk chiffrées de bout en bout via `/ws/relay`, ce qui garantit un fonctionnement fiable à travers les pare-feu d'entreprise et avec tous les hôtes RustDesk `1.4.1+ / 1.5.x`, sans les limitations des sockets natifs des navigateurs.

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
| `CINDER_DATA_DIR` | `./data` | Répertoire contenant `id_ed25519`, `master.key` et la base SQLite par défaut. |
| `CINDER_DATABASE_URL` | `sqlite://<data-dir>/cinderdesk.sqlite3` | URL de fichier SQLite ou URI de connexion PostgreSQL (`postgres://...`). |
| `CINDER_PUBLIC_HOST` | *(non défini)* | Nom d'hôte ou IP publique annoncé pour les points de terminaison relais (`<host>:21117`) et le guide de configuration client. |
| `CINDER_PUBLIC_WEB_URL` | *(non défini)* | URL publique `https://` de base de la console Web (**requise pour les callbacks SSO OIDC** et les vérifications d'origine du WebClient). |
| `CINDER_RELAY_SERVERS` | `<public-host>:21117` | Liste séparée par des virgules des points de terminaison relais `host:port` autorisés. |
| `CINDER_TRUSTED_PROXIES` | `127.0.0.1,::1` | Adresses IP ou plages CIDR de reverse proxies de confiance séparées par des virgules pour l'analyse `X-Forwarded-For` (rightmost-untrusted) et `X-Forwarded-Proto`. |
| `CINDER_BIND_IP` | `0.0.0.0` | Adresse d'écoute pour les ports natifs RustDesk (`21115`/`21116`/`21117`). |
| `CINDER_API_BIND_IP` | `127.0.0.1` | Adresse d'écoute pour l'API HTTP/WS (`21114`). |
| `CINDER_MASTER_KEY` | *(fichier généré automatiquement)* | Clé maître de chiffrement de 32 octets (hex/base64) remplaçant `<data-dir>/master.key`. |
| `CINDER_METRICS_BIND_IP` / `CINDER_METRICS_PORT` | `127.0.0.1` / `9090` | Écouteur interne Prometheus `/metrics` (définissez `CINDER_DISABLE_METRICS=true` pour le désactiver ; associable à `CINDER_METRICS_TOKEN`). |
| `CINDER_BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | *(non défini)* | Identifiants administrateur d'amorçage appliqués une seule fois lorsque la table `users` est vide. |
| `CINDER_ALLOW_INSECURE_COOKIES` | `false` | Option de secours réservée au réseau local/développement permettant les cookies de rafraîchissement admin sans attribut `Secure` en HTTP clair (ne jamais activer sur Internet). |

---

## Exploitation, migration et reprise après sinistre

### Importer des données SQLite `hbbs` existantes

```bash
cinderdesk import-hbbs --data-dir /data /path/to/db_v2.sqlite3
```

### Sauvegarde et restauration (clés critiques + base de données)

Sauvegardez systématiquement **à la fois** la base de données **et** les éléments cryptographiques présents dans `CINDER_DATA_DIR` :

1. **`id_ed25519` / `id_ed25519.pub`** — paire de clés d'identité du serveur reconnue par les clients RustDesk.
2. **`master.key`** (ou `CINDER_MASTER_KEY`) — clé d'enveloppe AEAD chiffrant les mots de passe des carnets d'adresses et les secrets enregistrés.
3. **Base de données** :
   - **SQLite** : sauvegarde à chaud via `sqlite3 cinderdesk.sqlite3 ".backup '/backup/cinderdesk.sqlite3'"`.
   - **PostgreSQL** : `pg_dump --format=custom "$CINDER_DATABASE_URL" > cinderdesk.dump` et restauration via `pg_restore --clean --if-exists --dbname="$CINDER_DATABASE_URL" cinderdesk.dump`.

Vérifiez l'intégrité avant d'ouvrir le trafic :

```bash
# Vérification après restauration SQLite
cinderdesk doctor --data-dir /data --skip-port-checks

# Vérification après restauration PostgreSQL
cinderdesk doctor --data-dir /data --database-url "$CINDER_DATABASE_URL" --skip-port-checks
```

### Bascule actif-passif PostgreSQL

En mode PostgreSQL, CinderDesk acquiert au démarrage un verrou consultatif de leader lié à la session (`PG_LEADER_LOCK_KEY`). Si le nœud primaire perd sa session de verrouillage, il déclenche un arrêt fail-closed dans un délai de drainage borné tandis qu'un nœud de secours partageant `CINDER_DATABASE_URL`, `id_ed25519` et `master.key` prend le relais de manière transparente.

### Mise à niveau de `v0.5.0` vers `v1.0.0` et retour arrière (rollback)

1. **Sauvegardez avant la mise à niveau** : créez un instantané de la base de données accompagné de `id_ed25519` et `master.key`.
2. **Ordre de mise à niveau en HA PostgreSQL** : arrêtez ou mettez à niveau tous les nœuds **standby** vers `v1.0.0` **en premier**, puis mettez à niveau et démarrez le nœud **primaire** afin que les migrations `0005`–`0006` s'exécutent proprement.
3. **Migration hors ligne optionnelle des codes de récupération TOTP** : exécutez `cinderdesk migrate-recovery-codes --data-dir /data` (ou laissez la migration paresseuse s'effectuer lors de la prochaine utilisation).
4. **Retour arrière pris en charge** : restaurez la sauvegarde de base de données antérieure à la mise à niveau avec `id_ed25519` et `master.key`.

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
