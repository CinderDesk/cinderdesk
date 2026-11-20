# CinderDesk

> A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), control plane, and embedded modern SPA console.

## Vision

**CinderDesk** fuses the official RustDesk network protocol engine with a native Rust control plane and a statically embedded single-page web console—compiled into **one zero-runtime-dependency binary**.

### Architectural Pillars

- **Protocol-Faithful Data Plane**: Wire-compatible with official RustDesk `1.4.1+ / 1.5.x` clients using vendored upstream `.proto` definitions (`prost`) and pure-Rust libsodium-compatible crypto—avoiding both fragile blind rewrites and deprecated upstream C dependencies (`hbb_common` / `sodiumoxide`).
- **In-Process Control Plane**: Runs `hbbs`, `hbbr`, and the `axum` API server inside a single `tokio` runtime—enabling real-time in-memory device presence, instant relay session revocation (Phase 2), and zero-overhead observability.
- **Single Static Binary**: Bundles the compiled modern SPA via `rust-embed` with no Nginx, PHP-FPM, or Node.js runtime required in production.
- **Flexible Storage**: First-class support for both embedded **SQLite** (zero-config out of the box) and **PostgreSQL** (for production fleets).

## Architecture & Status

🚧 **M0 Protocol & Interop Spike** — Architecture blueprint finalized in [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](./LICENSE).
