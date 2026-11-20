# Vendored Upstream Protocol Definitions

- **File**: `rendezvous.proto`
- **Source Repository**: `https://github.com/rustdesk/hbb_common`
- **Pinned Upstream Tag**: `rustdesk/rustdesk` `1.5.0`
- **Pinned `hbb_common` Commit**: `229b904508364c8997aad0fb5af57effac859f60`
- **1.4.1 Compatibility Baseline**: Verified via `diff` against `rustdesk/rustdesk` `1.4.1` (`hbb_common` commit `f91459c4ab80fc3cfdef0882b2af51f984bc914c`). `1.5.0`'s `rendezvous.proto` is a wire-compatible superset of `1.4.1` and includes `IdPk`, `KxParams`, `KeyExchange` v1 `signed_params`, `webrtc_sdp_offer` / `webrtc_sdp_answer`, and `IceCandidate`.
- **License**: Upstream `hbb_common` is AGPL-3.0-only, matching CinderDesk's AGPL-3.0-only license.
