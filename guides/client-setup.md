# RustDesk Client Configuration Guide

CinderDesk is wire-compatible with official **RustDesk `1.4.1+` and `1.5.x`** desktop and mobile clients, including encrypted signaling (`KeyExchange v0/v1`), direct P2P hole-punching, WebRTC direct P2P signaling mediation, relay fallback, login/2FA/OIDC authentication, and synchronized address books.

---

## 1. Gather Your Four Server Values

You can copy all values directly from the **Setup Guide** tab inside the CinderDesk Web Console (`https://rd.example.com`), or collect them from your server:

| Field | Example Value | Where to Find It |
|---|---|---|
| **ID Server** | `rd.example.com` | Your `CINDER_PUBLIC_HOST` (port `21116` is default; append `:port` only if customized) |
| **Relay Server** | `rd.example.com` | Your `CINDER_PUBLIC_HOST` (port `21117` is default) |
| **API Server** | `https://rd.example.com` | Your `CINDER_PUBLIC_WEB_URL` |
| **Key** | `aBcDeFgHiJk...=` | Output of `cinderdesk keygen --data-dir /data` or contents of `<data-dir>/id_ed25519.pub` |
| **STUN / ICE Server** *(optional, RustDesk 1.5.x)* | `stun:rd.example.com:21116` | Shown in **Setup Guide** when built-in STUN (`CINDER_STUN_MODE=builtin`, default) or `custom` is enabled; paste into RustDesk 1.5.x `ice-servers` to replace default third-party public STUN servers. |

> **Important**: Never share `<data-dir>/id_ed25519` (the private key). Only distribute the base64 **Public Key** from `id_ed25519.pub` or `cinderdesk keygen`.

---

## 2. Configure Desktop Clients (Windows / macOS / Linux)

1. Open **RustDesk** on the endpoint.
2. Click the menu icon (`⋮` or **Settings**) next to your Device ID.
3. Navigate to **Network** and click **Unlock network settings** (requires local admin/sudo on the endpoint).
4. Click **ID/Relay Server** and enter:
   - **ID Server**: `rd.example.com`
   - **Relay Server**: `rd.example.com`
   - **API Server**: `https://rd.example.com`
   - **Key**: *(paste your base64 Public Key)*
5. Click **Apply**.
6. Return to the RustDesk home screen and wait 2–5 seconds. The status bar at the bottom should display a green dot and **"Ready"**.

### Fast One-Click Import (Config String)

In the CinderDesk Web Console → **Setup Guide**, click **Copy Config String** to copy the encoded RustDesk server configuration string. On the RustDesk client, open **Settings → Network → ID/Relay Server** and click **Import Server Config** (clipboard icon) to populate all four fields automatically.

---

## 3. Configure Mobile Clients (iOS / Android)

1. Open the **RustDesk** mobile app.
2. Tap **Settings** (bottom navigation bar) → **ID/Relay Server**.
3. Either:
   - Enter **ID Server**, **Relay Server**, **API Server**, and **Key** manually, **or**
   - Paste the config string copied from the CinderDesk Web Console **Setup Guide**.
4. Tap **Confirm / Apply**. Return to the home tab and confirm the status changes to **Ready**.

---

## 4. Signing In to RustDesk Client & Address Book Sync

When **API Server** (`https://rd.example.com`) is configured, users can sign in directly inside the RustDesk client:

1. Click **Login** in the RustDesk client (top-left account menu or Address Book tab).
2. Choose either:
   - **Local Account**: enter your CinderDesk username and password (plus 6-digit TOTP 2FA code if enabled).
   - **OIDC SSO**: click the configured SSO provider button to complete PKCE login in your browser.
3. Once signed in:
   - Your **Personal Address Book** and any **Shared Address Books** granted to your user/group automatically sync to the RustDesk client.
   - Devices registered under your account can be managed from the Web Console **Fleet** and **Address Book** views.

---

## 5. Admission Modes & What Clients Experience

Depending on your server's **Admission Mode** (configured in Web Console → **Settings → Security & Access**):

| Admission Mode | Peer Registration (`:21116`) | Initiating a Connection |
|---|---|---|
| **`open`** *(default)* | Any client with the matching **Key** can register and appear online. | Any client with the matching **Key** can connect (standard RustDesk behavior). |
| **`authenticated_only`** | Any client with the matching **Key** can register. | Only signed-in CinderDesk users (or WebClient sessions) can initiate connections. |
| **`strict_acl`** | Devices must be registered and authorized via Device Groups / ACLs. | Connections are permitted **only** when an explicit `ro`, `rw`, or `full` ACL grants the signed-in user (or their User Group) access to the target device (or its Device Group). |

See [guides/sso-and-security.md](./sso-and-security.md) for a full walkthrough of groups, ACLs, and OIDC SSO.

---

## 6. Headless / Automated Deployment Tips

For fleet-wide rollouts on Linux/macOS/Windows:

- **RustDesk CLI config import** (supported on recent RustDesk desktop builds):
  ```bash
  rustdesk --config "<paste-config-string-from-setup-guide>"
  ```
- **Verify connectivity** from an endpoint before troubleshooting client settings:
  ```bash
  # HTTPS API reachable
  curl -fsS https://rd.example.com/readyz

  # Signaling & relay TCP ports reachable
  nc -zv rd.example.com 21115 21116 21117
  ```
