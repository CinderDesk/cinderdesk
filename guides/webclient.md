# Browser Remote Desktop (WebClient) Guide

CinderDesk embeds a zero-plugin **Browser Remote Desktop Client (WebClient)** directly inside the Web Console—allowing authorized users to control any online RustDesk host (`1.4.1+` / `1.5.x`) straight from a modern web browser without installing native software.

---

## 1. Browser & Environment Requirements

| Requirement | Details |
|---|---|
| **Supported Browsers** | Chrome / Edge **120+**, Firefox **130+**, Safari **17.4+** |
| **Required Web APIs** | WebCodecs (`VideoDecoder`), WebRTC (`RTCPeerConnection` / `RTCDataChannel`), `OffscreenCanvas`, Web Workers, WebSockets |
| **Secure Context** | **HTTPS (`WSS`)** is mandatory in production (`http://localhost` / `http://127.0.0.1` works for local testing) |
| **Reverse Proxy** | Must proxy WebSocket upgrades on `/ws/id` and `/ws/relay` with `proxy_buffering off` and a generous idle timeout (e.g. `3600s`) |

---

## 2. Security & Encryption Architecture

Every browser session maintains full end-to-end encryption (E2EE) between the browser and the target RustDesk host—CinderDesk never decrypts screen frames, keyboard/mouse input, or clipboard text:

1. **Authenticated Session Bootstrap**: Clicking **Connect (Web)** calls `POST /admin/api/webclient/sessions`, which verifies user authentication, RBAC/ACL permissions, and server policy, then issues **single-use, 30-second ephemeral tickets** (for `/ws/id` and `/ws/relay`) anchored to the exact `target_peer_id` and `target_public_key`, along with server-resolved ICE/STUN configuration.
2. **Strict Origin & Host Verification**: WebSocket upgrades enforce RFC 6454 `Origin` matching against `CINDER_PUBLIC_WEB_URL` and `Host`.
3. **Mandatory Signed Signaling (`KeyExchange v1`)**: On `/ws/id`, the browser verifies the server's Ed25519 signature and pins the target host's identity (`IdPk`) fail-closed before proceeding.
4. **End-to-End Peer Encryption**: Over both **WebRTC DataChannel P2P** (DTLS fingerprint pinned against `IdPk.dtls_fingerprint`) and **`/ws/relay`**, the browser completes RustDesk's peer `SignedId` + ephemeral **X25519** (`curve25519`) key exchange directly with the remote host, encrypting all `Message` protobuf frames inside **XSalsa20-Poly1305** (with key zeroization on disconnect).
5. **Isolated Worker Pipeline**: Cryptography, protobuf decoding, WebCodecs video decoding, and `OffscreenCanvas` rendering run inside a dedicated Web Worker (`session.worker.ts`) to keep the browser UI responsive.

---

## 3. Transport: Direct WebRTC P2P + Automatic `/ws/relay` Fallback

Starting in **v1.1.0**, WebClient automatically negotiates the lowest-latency transport available:

- **Direct WebRTC DataChannel P2P (`WebRTC Direct`)**:
  - When connecting to RustDesk `1.5.x` hosts (unless `CINDER_ALWAYS_USE_RELAY=true` or the user enables **Force Relay**), WebClient gathers ICE candidates using CinderDesk's **built-in RFC 5389 STUN server on `:21116/udp`** (zero external third-party STUN dependencies by default; custom STUN/TURN servers are also configurable via `CINDER_STUN_MODE` / `CINDER_ICE_SERVERS`).
  - DTLS certificates are verified against the signed host `IdPk` fingerprint, and the full RustDesk E2EE handshake runs inside the DataChannel.
  - Even with zero `/ws/relay` traffic, CinderDesk's server-verified WebClient session attribution (`v1.1.1+`) accurately records the operator identity and `WebRTC Direct` transport in **Audit Logs**.
- **Seamless WebSocket Relay Fallback (`Relay`)**:
  - If the remote host runs RustDesk `1.4.x`, sits behind a strict symmetric NAT without TURN, or WebRTC negotiation does not complete within the race window, WebClient automatically and transparently falls back to `/ws/relay` without interrupting the session.
- **Live Transport Indicator**:
  - The top session toolbar displays a real-time **Transport Badge** (`WebRTC Direct` in emerald or `Relay` in amber) alongside active video codec, resolution, FPS, RTT, and bitrate telemetry.

---

## 4. Launching a Session & Saved Host Passwords

1. Open the **Fleet** or **Device Detail** view in the CinderDesk Web Console.
2. Locate an **Online** device and click **Connect (Web)** (you may also configure pre-connect preferences before clicking **Connect**).
3. Enter the remote host's RustDesk password (if required) or click **Request Approval** to prompt the remote user to accept the session manually.
4. **Encrypted Remember Password (`v1.1.0+`)**:
   - Check **Remember password** on the password prompt to save the host password for one-click future logins.
   - Saved passwords are stored per-user and per-device in the CinderDesk database, encrypted at rest with **AES-256-GCM** using the server's `master.key` AEAD envelope (never stored in browser `localStorage`), and can be forgotten at any time from the session dialog or invalidated automatically if the password is rejected by the host.

---

## 5. Native IME / CJK Keyboard Input & Ergonomics

WebClient supports full native input methods (Chinese Pinyin/Wubi, Japanese Hiragana/Kanji, Korean Hangul, dead keys, and accented European layouts) on **macOS, Windows, and Linux** targets:

- **Seamless Browser IME Composition**: Typing with your local OS IME inside the browser captures `compositionend` committed Unicode text and delivers it directly to the remote host via RustDesk's Unicode character path (`KeyEvent::chr`)—eliminating garbled keystrokes or dead IME states on remote macOS and Windows hosts.
- **Cross-OS Modifier Adaptation**: Automatic keyboard mode handling plus optional **Swap Ctrl / Cmd** for controlling Windows/Linux from macOS or vice versa.

---

## 6. Floating Options & Clipboard Popovers

Both **Options** and **Clipboard** open as non-intrusive floating popovers pinned to the top-right corner of the viewport—so adjusting settings never compresses or distorts the remote desktop canvas. Press `Esc`, click the `×` button, or click the remote canvas to dismiss.

### Input & Ergonomics

| Option | Behavior |
|---|---|
| **Invert Mouse Wheel** | Reverses vertical & horizontal scroll direction (ideal when controlling Windows/Linux from macOS Natural Scroll, or vice versa). |
| **Wheel Speed** | Scales scroll delta sensitivity (`0.5×`, `1×`, `1.5×`, `2×`). |
| **Swap Ctrl / Cmd** | Swaps `Control` and `Meta` (`⌘` / `Win`) keys for cross-OS shortcuts. |
| **Show Remote Cursor** | Toggles rendering of the host-supplied cursor bitmap (`CursorData`). |
| **View Only** | Disables all outbound keyboard, mouse, and clipboard events while continuing to view the remote screen. |
| **Release Stuck Keys** | Sends key-up events for all modifier keys (`Ctrl`, `Alt`, `Shift`, `Meta`) if a key gets stuck after switching browser tabs. |

### Display, Quality & Codec

| Option | Behavior |
|---|---|
| **Image Quality** | `Low`, `Balanced`, or `Best` (maps to RustDesk `ImageQuality` presets). |
| **Max FPS** | `Auto`, `30`, or `60` FPS cap sent to the host encoder. |
| **Preferred Video Codec** | `Auto`, `VP9`, `H.264`, `AV1`, `VP8`, or `H.265` (filtered automatically against browser WebCodecs `VideoDecoder.isConfigSupported` capabilities). |
| **Multi-Monitor Switcher** | Switch between online remote displays directly from the toolbar when the host has multiple screens. |
| **Refresh Screen** | Requests an immediate keyframe / display refresh from the host. |

### Host Session Controls & Clipboard

| Option | Behavior |
|---|---|
| **Clipboard Auto-Sync** | Automatically pushes/pulls UTF-8 text clipboard updates when permitted by the host. Manual Send/Copy is always available in the floating **Clipboard** popover. |
| **Lock on Disconnect** | Tells the remote host to lock its OS screen automatically when the browser session closes. |
| **Block Remote Input** | Blocks physical keyboard/mouse input on the remote host (requires host permission; displays live host feedback if unsupported or denied). |
| **Privacy Mode** | Blanks the remote physical monitor during control (requires host OS & RustDesk permission; displays live host feedback). |
| **Lock Remote Screen** | Immediately triggers an OS screen lock on the remote host. |
| **Reset Defaults** | Restores all browser-side WebClient preferences (`localStorage`) to defaults. |
