# Vendored Upstream Protocol Definitions

All vendored `.proto` definitions match CinderDesk's `AGPL-3.0-only` license.

## 1. Signaling Protocol (`rendezvous.proto`)

- **File**: `protos/rendezvous.proto`
- **Source Repository**: `https://github.com/rustdesk/hbb_common`
- **Pinned Upstream Tag**: `rustdesk/rustdesk` `1.5.0`
- **Pinned `hbb_common` Commit**: `229b904508364c8997aad0fb5af57effac859f60`
- **1.4.1 Compatibility Baseline**: Verified via `diff` against `rustdesk/rustdesk` `1.4.1` (`hbb_common` commit `f91459c4ab80fc3cfdef0882b2af51f984bc914c`). `1.5.0`'s `rendezvous.proto` is a wire-compatible superset of `1.4.1` and includes `IdPk`, `KxParams`, `KeyExchange` v1 `signed_params`, `webrtc_sdp_offer` / `webrtc_sdp_answer`, and `IceCandidate`.

## 2. Desktop Session Protocol (`message.proto`)

- **File**: `protos/message.proto`
- **Source Repository**: `https://github.com/rustdesk/rustdesk`
- **Pinned Upstream Tag**: `rustdesk/rustdesk` `1.5.0`
- **Pinned Commit & Path**: `fada664df7a294d1d1a9ca3e7cd3637069122f17` · `libs/base/protos/message.proto`
- **Size & SHA-256**: `22,568` bytes · `d4acf89c7b73ebe26246068112b7134b56447f2bf73095106508b20b67fe933e`
- **1.4.1 Compatibility Baseline**: Verified via `diff` against `rustdesk/hbb_common` commit `f91459c4ab80fc3cfdef0882b2af51f984bc914c` (`protos/message.proto`, `19,920` bytes, SHA-256 `5bf448bf006cbda2cba512960b991598a4ac035ae0b5c7982fd4815cfc3ff76e`). `1.5.0`'s `message.proto` is a wire-compatible superset of `1.4.1` (moving `IdPk` to `rendezvous.proto`, adding `PublicKey.kx_version = 3`, `CursorData.id` / `Message.cursor_id` JS string annotation, and additive fields only).
