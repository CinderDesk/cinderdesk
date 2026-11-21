-- CinderDesk PostgreSQL Core Schema (v0.1 / Rework-Free Parity with SQLite 0001-0003)
-- Canonical Dual-Engine Type Contract (ARCHITECTURE.md §5.3):
--   IDs:        UUID (UUIDv7)
--   Timestamps: TIMESTAMPTZ (explicitly supplied in UTC from Rust; sub-second precision preserved)
--   Booleans:   BOOLEAN
--   Binary:     BYTEA
--   JSON:       JSONB
--   Peer ID:    VARCHAR(100)

-- 1. Users
CREATE TABLE users (
    id                      UUID PRIMARY KEY NOT NULL,
    username                TEXT NOT NULL,
    username_norm           TEXT NOT NULL,
    email                   TEXT NULL,
    email_norm              TEXT NULL,
    display_name            TEXT NULL,
    password_hash           TEXT NULL,
    role                    TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'operator', 'user')),
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    totp_enabled            BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret_enc         TEXT NULL,
    totp_recovery_codes_enc TEXT NULL,
    token_version           BIGINT NOT NULL DEFAULT 1,
    note                    TEXT NULL,
    last_login_at           TIMESTAMPTZ NULL,
    created_at              TIMESTAMPTZ NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_users_username_norm ON users (username_norm);
CREATE UNIQUE INDEX idx_users_email_norm ON users (email_norm) WHERE email_norm IS NOT NULL;

-- 2. User Groups & Members
CREATE TABLE user_groups (
    id          UUID PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    name_norm   TEXT NOT NULL,
    note        TEXT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_user_groups_name_norm ON user_groups (name_norm);

CREATE TABLE user_group_members (
    user_group_id UUID NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (user_group_id, user_id)
);

CREATE INDEX idx_user_group_members_user_id ON user_group_members (user_id);

-- 3. Device Groups & ACLs
CREATE TABLE device_groups (
    id          UUID PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    name_norm   TEXT NOT NULL,
    note        TEXT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_device_groups_name_norm ON device_groups (name_norm);

CREATE TABLE device_group_acls (
    id              UUID PRIMARY KEY NOT NULL,
    device_group_id UUID NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    principal_type  TEXT NOT NULL CHECK (principal_type IN ('user', 'user_group')),
    principal_id    UUID NOT NULL,
    permission      TEXT NOT NULL CHECK (permission IN ('ro', 'rw', 'full')),
    UNIQUE (device_group_id, principal_type, principal_id)
);

-- 4. Devices (aligned with hbbs db_v2.sqlite3 + /api/sysinfo + F03 HTTP telemetry split)
CREATE TABLE devices (
    id                UUID PRIMARY KEY NOT NULL,
    legacy_guid       BYTEA NULL,
    peer_id           VARCHAR(100) NOT NULL,
    hw_uuid           BYTEA NULL,
    pk                BYTEA NULL CHECK (pk IS NULL OR octet_length(pk) = 32),
    owner_user_id     UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    device_group_id   UUID NULL REFERENCES device_groups(id) ON DELETE SET NULL,
    alias             TEXT NULL,
    hostname          TEXT NULL,
    os_username       TEXT NULL,
    platform          TEXT NULL,
    os                TEXT NULL,
    cpu               TEXT NULL,
    memory            TEXT NULL,
    client_version    TEXT NULL,
    last_ip           TEXT NULL,
    http_last_ip      TEXT NULL,
    mac_address       TEXT NULL,
    info_json         JSONB NULL,
    status            TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'pending', 'blocked')),
    note              TEXT NULL,
    last_seen_at      TIMESTAMPTZ NULL,
    http_last_seen_at TIMESTAMPTZ NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_devices_peer_id ON devices (peer_id);
CREATE UNIQUE INDEX idx_devices_legacy_guid ON devices (legacy_guid) WHERE legacy_guid IS NOT NULL;
CREATE INDEX idx_devices_hw_uuid ON devices (hw_uuid);
CREATE INDEX idx_devices_owner_user_id ON devices (owner_user_id);
CREATE INDEX idx_devices_device_group_id ON devices (device_group_id);
CREATE INDEX idx_devices_status ON devices (status);

-- 5. Modern GUID-Scoped Address Books (5 Normalized Tables)
CREATE TABLE address_books (
    id            UUID PRIMARY KEY NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('personal', 'shared')),
    owner_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    name          TEXT NOT NULL,
    note          TEXT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_address_books_personal_owner
    ON address_books (owner_user_id)
    WHERE kind = 'personal';

CREATE TABLE address_book_rules (
    id             UUID PRIMARY KEY NOT NULL,
    ab_id          UUID NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'user_group', 'everyone')),
    principal_id   UUID NULL,
    rule           SMALLINT NOT NULL CHECK (rule IN (1, 2, 3)),
    CHECK (
        (principal_type = 'everyone' AND principal_id IS NULL)
        OR (principal_type <> 'everyone' AND principal_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX idx_ab_rules_principal
    ON address_book_rules (ab_id, principal_type, principal_id)
    WHERE principal_id IS NOT NULL;

CREATE UNIQUE INDEX idx_ab_rules_everyone
    ON address_book_rules (ab_id)
    WHERE principal_type = 'everyone';

CREATE TABLE address_book_tags (
    id         UUID PRIMARY KEY NOT NULL,
    ab_id      UUID NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    color      BIGINT NOT NULL DEFAULT 4280391411,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (ab_id, name),
    UNIQUE (ab_id, id)
);

CREATE TABLE address_book_peers (
    id                 UUID PRIMARY KEY NOT NULL,
    ab_id              UUID NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    peer_id            VARCHAR(100) NOT NULL,
    alias              TEXT NULL,
    username           TEXT NULL,
    hostname           TEXT NULL,
    platform           TEXT NULL,
    password_hash      TEXT NULL,
    password_enc       TEXT NULL,
    force_always_relay BOOLEAN NOT NULL DEFAULT FALSE,
    rdp_port           TEXT NULL,
    rdp_username       TEXT NULL,
    note               TEXT NULL,
    extra_json         JSONB NULL,
    created_at         TIMESTAMPTZ NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL,
    UNIQUE (ab_id, peer_id),
    UNIQUE (ab_id, id)
);

CREATE INDEX idx_ab_peers_peer_id ON address_book_peers (peer_id);

CREATE TABLE address_book_peer_tags (
    ab_id      UUID NOT NULL,
    ab_peer_id UUID NOT NULL,
    tag_id     UUID NOT NULL,
    PRIMARY KEY (ab_peer_id, tag_id),
    FOREIGN KEY (ab_id, ab_peer_id) REFERENCES address_book_peers(ab_id, id) ON DELETE CASCADE,
    FOREIGN KEY (ab_id, tag_id) REFERENCES address_book_tags(ab_id, id) ON DELETE CASCADE
);

-- 6. Access Tokens
CREATE TABLE access_tokens (
    id               UUID PRIMARY KEY NOT NULL,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash       TEXT NOT NULL UNIQUE,
    scope            TEXT NOT NULL CHECK (scope IN ('client', 'admin_refresh', 'admin_pat')),
    peer_id          VARCHAR(100) NULL,
    device_uuid      BYTEA NULL,
    device_info_json JSONB NULL,
    family_id        TEXT NULL,
    replaced_by_id   TEXT NULL,
    created_ip       TEXT NULL,
    last_used_at     TIMESTAMPTZ NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_access_tokens_user_revoked ON access_tokens (user_id, revoked_at);
CREATE INDEX idx_access_tokens_user_device ON access_tokens (user_id, device_uuid);
CREATE INDEX idx_access_tokens_family ON access_tokens (family_id);
CREATE INDEX idx_access_tokens_expires ON access_tokens (expires_at);

-- 7. OIDC & System Settings
CREATE TABLE oidc_providers (
    id                UUID PRIMARY KEY NOT NULL,
    name              TEXT NOT NULL UNIQUE,
    issuer_url        TEXT NOT NULL,
    client_id         TEXT NOT NULL,
    client_secret_enc TEXT NOT NULL,
    scopes            TEXT NULL,
    auto_register     BOOLEAN NOT NULL DEFAULT FALSE,
    is_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE user_identities (
    id          UUID PRIMARY KEY NOT NULL,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    subject     TEXT NOT NULL,
    email       TEXT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (provider_id, subject)
);

CREATE TABLE oidc_auth_sessions (
    code_hash         TEXT PRIMARY KEY NOT NULL,
    provider_id       UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    state             TEXT NOT NULL,
    nonce             TEXT NOT NULL,
    pkce_verifier_enc TEXT NULL,
    peer_id           VARCHAR(100) NULL,
    device_uuid       BYTEA NULL,
    device_info_json  JSONB NULL,
    resolved_token_id UUID NULL REFERENCES access_tokens(id) ON DELETE SET NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE system_settings (
    key        TEXT PRIMARY KEY NOT NULL,
    value_json JSONB NULL,
    value_enc  TEXT NULL,
    updated_by TEXT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- 8. Audit Tables (Strictly NO Foreign Keys to devices or users)
CREATE TABLE connection_audits (
    id             UUID PRIMARY KEY NOT NULL,
    conn_id        TEXT NULL,
    session_id     TEXT NULL,
    relay_uuid     TEXT NULL,
    client_nonce   TEXT NULL,
    source         TEXT NOT NULL CHECK (source IN ('client_report', 'server_relay', 'merged')),
    conn_type      SMALLINT NULL,
    action         TEXT NULL,
    source_peer_id VARCHAR(100) NULL,
    source_name    TEXT NULL,
    source_ip      TEXT NULL,
    target_peer_id VARCHAR(100) NOT NULL,
    target_hw_uuid BYTEA NULL,
    actor_user_id  TEXT NULL,
    relay_mode     TEXT NULL CHECK (relay_mode IS NULL OR relay_mode IN ('p2p', 'relay', 'webrtc', 'unknown')),
    bytes_tx       BIGINT NULL,
    bytes_rx       BIGINT NULL,
    opened_at      TIMESTAMPTZ NOT NULL,
    closed_at      TIMESTAMPTZ NULL,
    duration_ms    BIGINT NULL,
    info_json      JSONB NULL
);

CREATE INDEX idx_conn_audits_conn_id ON connection_audits (conn_id);
CREATE INDEX idx_conn_audits_relay_uuid ON connection_audits (relay_uuid);
CREATE UNIQUE INDEX idx_conn_audits_target_nonce
    ON connection_audits (target_peer_id, client_nonce)
    WHERE client_nonce IS NOT NULL;
CREATE UNIQUE INDEX idx_conn_audits_server_session_unique
    ON connection_audits (session_id)
    WHERE source = 'server_relay' AND session_id IS NOT NULL;
CREATE INDEX idx_conn_audits_target_conn_opened
    ON connection_audits (target_peer_id, conn_id, opened_at DESC)
    WHERE source = 'client_report' AND conn_id IS NOT NULL;
CREATE INDEX idx_conn_audits_target_opened ON connection_audits (target_peer_id, opened_at DESC);
CREATE INDEX idx_conn_audits_source_opened ON connection_audits (source_peer_id, opened_at DESC);
CREATE INDEX idx_conn_audits_opened ON connection_audits (opened_at DESC);

CREATE TABLE file_audits (
    id             UUID PRIMARY KEY NOT NULL,
    conn_id        TEXT NULL,
    client_nonce   TEXT NULL,
    source_peer_id VARCHAR(100) NULL,
    source_ip      TEXT NULL,
    target_peer_id VARCHAR(100) NOT NULL,
    target_hw_uuid BYTEA NULL,
    actor_user_id  TEXT NULL,
    direction      SMALLINT NOT NULL CHECK (direction IN (0, 1)),
    is_file        BOOLEAN NOT NULL,
    path           TEXT NOT NULL,
    files_json     JSONB NULL,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX idx_file_audits_target_nonce
    ON file_audits (target_peer_id, client_nonce)
    WHERE client_nonce IS NOT NULL;
CREATE INDEX idx_file_audits_target_created ON file_audits (target_peer_id, created_at DESC);
CREATE INDEX idx_file_audits_created ON file_audits (created_at DESC);

CREATE TABLE security_audit_logs (
    id             UUID PRIMARY KEY NOT NULL,
    event_type     TEXT NOT NULL,
    actor_user_id  TEXT NULL,
    actor_username TEXT NULL,
    actor_ip       TEXT NULL,
    target_type    TEXT NULL,
    target_id      TEXT NULL,
    metadata_json  JSONB NULL,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_security_audit_created ON security_audit_logs (created_at DESC);
CREATE INDEX idx_security_audit_type_created ON security_audit_logs (event_type, created_at DESC);
