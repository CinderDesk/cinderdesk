# syntax=docker/dockerfile:1.7

# Stage 1: Build lean React 19 SPA (`web/dist`, <150 KB gzipped initial JS)
FROM node:22-alpine AS web-builder
WORKDIR /src/web
RUN corepack enable && corepack prepare pnpm@12.21.0 --activate
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
COPY scripts/check_web_bundle_budget.mjs /src/scripts/check_web_bundle_budget.mjs
RUN pnpm typecheck && pnpm lint && pnpm build && node /src/scripts/check_web_bundle_budget.mjs dist && rm -rf dist/.vite

# Stage 2: Build static Linux musl single binary with embedded SPA
FROM rust:1.94-alpine AS rust-builder
WORKDIR /src
RUN apk add --no-cache musl-dev protobuf-dev
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY --from=web-builder /src/web/dist ./web/dist
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add "$TARGET"; \
    cargo build --release --locked --target "$TARGET" -p cinderdesk; \
    cp "target/$TARGET/release/cinderdesk" /usr/local/bin/cinderdesk; \
    mkdir -p /empty-data

# Stage 3: Minimal shell-less nonroot distroless runtime image
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=rust-builder --chown=65532:65532 /empty-data /data
WORKDIR /data
COPY --from=rust-builder /usr/local/bin/cinderdesk /usr/local/bin/cinderdesk

ENV CINDER_DATA_DIR=/data \
    CINDER_BIND_IP=0.0.0.0 \
    CINDER_API_BIND_IP=0.0.0.0 \
    CINDER_METRICS_BIND_IP=127.0.0.1

EXPOSE 21114/tcp 21115/tcp 21116/tcp 21116/udp 21117/tcp

ENTRYPOINT ["/usr/local/bin/cinderdesk"]
CMD ["serve"]
