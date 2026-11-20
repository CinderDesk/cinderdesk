# CinderDesk

> A pure-Rust, single-binary RustDesk server (`hbbs` + `hbbr`), control plane, and embedded modern SPA console.

## Vision

**CinderDesk** fuses the official RustDesk network protocol engine with a native Rust control plane and a statically embedded single-page web console—compiled into **one zero-runtime-dependency binary**.

### Architectural Pillars

- **Protocol-Faithful Data Plane**: Built directly atop the Rust `rustdesk-server` (`hbbs` / `hbbr` / `hbb_common`) stack with upstream signaling compatibility fixes, avoiding fragile clean-room protocol rewrites.
- **In-Process Control Plane**: Runs `hbbs`, `hbbr`, and the `axum` API server inside a single `tokio` runtime—enabling real-time in-memory device presence, instant session revocation, and zero-overhead observability.
- **Single Static Binary**: Bundles the compiled modern SPA via `rust-embed` with no Nginx, PHP-FPM, or Node.js runtime required in production.
- **Flexible Storage**: First-class support for both embedded **SQLite** (zero-config out of the box) and **PostgreSQL** (for production fleets).

## Status

🚧 **Early bootstrap / Architecture design phase.**

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](https://www.gnu.org/licenses/agpl-3.0.en.html).
