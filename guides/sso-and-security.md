# Access Control, OIDC SSO & Security Hardening

CinderDesk ships with an integrated identity and authorization plane designed for teams and enterprises—combining local accounts, **RFC 6238 TOTP 2FA**, **OIDC Single Sign-On (PKCE S256)**, fine-grained **RBAC/ACL rules**, and **AEAD secret encryption**.

---

## 1. Admission Modes

Configure your fleet's admission mode in **Web Console → Settings → Access & Security**:

| Mode | Who Can Register Devices (`:21116`) | Who Can Initiate Remote Sessions | Recommended Use Case |
|---|---|---|---|
| **`open`** | Any RustDesk client configured with your server's Public Key (`id_ed25519.pub`). | Any client with your Public Key. | Personal use, open migration from `hbbs`, initial rollout. |
| **`authenticated_only`** | Any client with your Public Key. | Only signed-in CinderDesk users (desktop/mobile client login or WebClient). | Teams that want every connection attributed to an authenticated user. |
| **`strict_acl`** | Managed fleet devices. | Only signed-in users whose account or **User Group** has an explicit **ACL rule** granting access to the target device or **Device Group**. | Enterprise / zero-trust environments requiring least-privilege access control. |

---

## 2. Roles, Groups & ACL Permissions

### User Roles (RBAC)

- **`admin`**: Full control over users, groups, ACLs, OIDC providers, server settings, fleet devices, active sessions, and audit logs.
- **`operator`**: Can view fleet status, connect to permitted devices, manage devices/groups/address books within granted permissions, and inspect operational data without modifying global security settings.
- **`user`**: Can sign in to RustDesk clients and Web Console, manage personal account/2FA/address books, and connect only to devices allowed by admission mode and ACLs.

### ACL Access Levels

When creating ACL rules (mapping a **User** or **User Group** → a **Device** or **Device Group**):

| Level | Permitted Actions |
|---|---|
| **`ro`** (Read-Only) | View remote desktop screen only (keyboard/mouse/clipboard/file control blocked by server-enforced `ControlPermissions`). |
| **`rw`** (Read-Write) | Interactive remote control (keyboard, mouse, clipboard, file transfer) without destructive host management actions. |
| **`full`** (Full Control) | Complete remote desktop and administrative control capabilities. |

---

## 3. OIDC Single Sign-On (SSO)

CinderDesk supports any standards-compliant OpenID Connect provider (**Authentik, Keycloak, Authelia, Microsoft Entra ID, Okta, Google Workspace, Pocket ID, Zitadel, Dex**, etc.) using **Authorization Code Flow + PKCE (`S256`)** and optional **Just-In-Time (JIT) user provisioning**.

### Prerequisite: Set `CINDER_PUBLIC_WEB_URL`

Ensure `CINDER_PUBLIC_WEB_URL` is set to your exact public HTTPS base URL with **no trailing slash**:

```env
CINDER_PUBLIC_WEB_URL=https://rd.example.com
```

### Required Redirect / Callback URLs in Your IdP

Register **both** callback URLs in your Identity Provider application:

| Login Flow | Exact Redirect URI |
|---|---|
| **Web Console SSO** | `https://rd.example.com/admin/api/auth/oidc/callback` |
| **RustDesk Desktop / Mobile Client SSO** | `https://rd.example.com/api/oidc/callback` |

### Configuring a Provider in Web Console

1. Open **Web Console → Settings → OIDC SSO Providers → Add Provider**.
2. Fill in:
   - **Name & Slug**: display label shown on login screens (e.g., `Company SSO` / `company`).
   - **Issuer URL**: the provider's OIDC issuer (must serve `<issuer>/.well-known/openid-configuration` over HTTPS).
   - **Client ID** & **Client Secret** *(secret is encrypted at rest with `master.key`)*.
   - **Scopes**: typically `openid profile email`.
   - **JIT Provisioning & Default Role**: enable to automatically create local user records on first OIDC sign-in (with `user`, `operator`, or `admin` default role, or claim-based role mapping).
3. Click **Test Discovery** to verify metadata & JWKS reachability, then **Enable**.

### Internal / Private-Network Corporate IdPs (SSRF Protection)

By default, CinderDesk's OIDC HTTP client blocks discovery/JWKS/token requests that resolve to loopback or RFC 1918 private IPs to prevent SSRF attacks. If your corporate IdP lives on an internal network (e.g. `auth.corp.internal` resolving to `10.x.x.x`), explicitly allowlist its exact hostname:

```env
CINDER_OIDC_ALLOW_PRIVATE_HOSTS=auth.corp.internal
```

*(HTTPS with valid certificates is still enforced.)*

---

## 4. Local Password Policy & TOTP 2FA

- **Password Policy**: Configurable in **Web Console → Settings** (minimum length, character classes, Unicode-aware validation, and username-similarity checks). Passwords are hashed with **Argon2id**.
- **TOTP 2FA (RFC 6238)**:
  - Every user can enroll an authenticator app (1Password, Bitwarden, Google Authenticator, Authy, etc.) from **Account → Security**.
  - On enrollment, CinderDesk generates single-use **Recovery Codes** stored as salted one-way Argon2id hashes.
  - Admins can enforce 2FA policies and inspect 2FA status per user.

### Emergency CLI Account Recovery

If an admin loses their password or authenticator device, run the CLI directly on the server (automatically revokes all prior sessions and refresh tokens):

```bash
# Reset a user's password (hidden interactive prompt)
cinderdesk user set-password --data-dir /var/lib/cinderdesk --username admin

# Reset password and force change on next login
cinderdesk user set-password --data-dir /var/lib/cinderdesk --username alice --must-change-password

# Disable / reset a user's TOTP 2FA
cinderdesk user reset-2fa --data-dir /var/lib/cinderdesk --username admin
```

For Docker deployments, prefix with `docker compose -f deploy/docker-compose.yml exec cinderdesk ...`.

---

## 5. Cryptographic Material & Secret Protection

CinderDesk protects sensitive data with two distinct cryptographic keys inside `CINDER_DATA_DIR`:

1. **`id_ed25519` / `id_ed25519.pub`** (`0600`): Server identity keypair (libsodium-compatible Ed25519) used by RustDesk clients to authenticate the signaling server and negotiate `KeyExchange v1`.
2. **`master.key`** (`0600`, or `CINDER_MASTER_KEY` env var): 32-byte AEAD envelope key encrypting sensitive database columns (OIDC client secrets, stored address-book passwords, TOTP secrets).
   - CinderDesk writes a **master-key canary** to the database on initialization and **refuses to boot** if `master.key` is missing or mismatched against an existing database—preventing accidental silent data corruption.

> **Critical**: Back up `id_ed25519`, `id_ed25519.pub`, and `master.key` securely alongside your database backups.
