-- CinderDesk SQLite Core Schema (v0.1 / Rework-Free Baseline)
-- Canonical Type Contract:
--   IDs:        TEXT (36-char lowercase UUIDv7)
--   Timestamps: INTEGER (UTC epoch milliseconds; CURRENT_TIMESTAMP is strictly forbidden)
--   Booleans:   INTEGER NOT NULL CHECK (col IN (0, 1))
--   Binary:     BLOB
--   JSON:       TEXT CHECK (col IS NULL OR json_valid(col))

-- 1. Users
CREATE TABLE users (
    id                      TEXT PRIMARY KEY NOT NULL,
    username                TEXT NOT NULL,
    username_norm           TEXT NOT NULL,
    email                   TEXT NULL,
    email_norm              TEXT NULL,
    display_name            TEXT NULL,
    password_hash           TEXT NULL,
    role                    TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'operator', 'user')),
    is_active               INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    totp_enabled            INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    totp_secret_enc         TEXT NULL,
    totp_recovery_codes_enc TEXT NULL,
    token_version           INTEGER NOT NULL DEFAULT 1,
    note                    TEXT NULL,
    last_login_at           INTEGER NULL,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_users_username_norm ON users (username_norm);
CREATE UNIQUE INDEX idx_users_email_norm ON users (email_norm) WHERE email_norm IS NOT NULL;

-- 2. User Groups & Members
CREATE TABLE user_groups (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    name_norm   TEXT NOT NULL,
    note        TEXT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_user_groups_name_norm ON user_groups (name_norm);

CREATE TABLE user_group_members (
    user_group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (user_group_id, user_id)
);

CREATE INDEX idx_user_group_members_user_id ON user_group_members (user_id);

-- 3. Device Groups & ACLs
CREATE TABLE device_groups (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    name_norm   TEXT NOT NULL,
    note        TEXT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_device_groups_name_norm ON device_groups (name_norm);

CREATE TABLE device_group_acls (
    id              TEXT PRIMARY KEY NOT NULL,
    device_group_id TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    principal_type  TEXT NOT NULL CHECK (principal_type IN ('user', 'user_group')),
    principal_id    TEXT NOT NULL,
    permission      TEXT NOT NULL CHECK (permission IN ('ro', 'rw', 'full')),
    UNIQUE (device_group_id, principal_type, principal_id)
);

-- 4. Devices (aligned with hbbs db_v2.sqlite3 + /api/sysinfo)
CREATE TABLE devices (
    id              TEXT PRIMARY KEY NOT NULL,
    legacy_guid     BLOB NULL,
    peer_id         TEXT NOT NULL,
    hw_uuid         BLOB NULL,
    pk              BLOB NULL CHECK (pk IS NULL OR length(pk) = 32),
    owner_user_id   TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    device_group_id TEXT NULL REFERENCES device_groups(id) ON DELETE SET NULL,
    alias           TEXT NULL,
    hostname        TEXT NULL,
    os_username     TEXT NULL,
    platform        TEXT NULL,
    os              TEXT NULL,
    cpu             TEXT NULL,
    memory          TEXT NULL,
    client_version  TEXT NULL,
    last_ip         TEXT NULL,
    mac_address     TEXT NULL,
    info_json       TEXT NULL CHECK (info_json IS NULL OR json_valid(info_json)),
    status          TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'pending', 'blocked')),
    note            TEXT NULL,
    last_seen_at    INTEGER NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_devices_peer_id ON devices (peer_id);
CREATE UNIQUE INDEX idx_devices_legacy_guid ON devices (legacy_guid) WHERE legacy_guid IS NOT NULL;
CREATE INDEX idx_devices_hw_uuid ON devices (hw_uuid);
CREATE INDEX idx_devices_owner_user_id ON devices (owner_user_id);
CREATE INDEX idx_devices_device_group_id ON devices (device_group_id);
CREATE INDEX idx_devices_status ON devices (status);

-- 5. Modern GUID-Scoped Address Books (5 Normalized Tables)
CREATE TABLE address_books (
    id            TEXT PRIMARY KEY NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('personal', 'shared')),
    owner_user_id TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
    name          TEXT NOT NULL,
    note          TEXT NULL,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_address_books_personal_owner
    ON address_books (owner_user_id)
    WHERE kind = 'personal';

CREATE TABLE address_book_rules (
    id             TEXT PRIMARY KEY NOT NULL,
    ab_id          TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'user_group', 'everyone')),
    principal_id   TEXT NULL,
    rule           INTEGER NOT NULL CHECK (rule IN (1, 2, 3)),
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
    id         TEXT PRIMARY KEY NOT NULL,
    ab_id      TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    color      INTEGER NOT NULL DEFAULT 4280391411,
    created_at INTEGER NOT NULL,
    UNIQUE (ab_id, name),
    UNIQUE (ab_id, id)
);

CREATE TABLE address_book_peers (
    id                 TEXT PRIMARY KEY NOT NULL,
    ab_id              TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
    peer_id            TEXT NOT NULL,
    alias              TEXT NULL,
    username           TEXT NULL,
    hostname           TEXT NULL,
    platform           TEXT NULL,
    password_hash      TEXT NULL,
    password_enc       TEXT NULL,
    force_always_relay INTEGER NOT NULL DEFAULT 0 CHECK (force_always_relay IN (0, 1)),
    rdp_port           TEXT NULL,
    rdp_username       TEXT NULL,
    note               TEXT NULL,
    extra_json         TEXT NULL CHECK (extra_json IS NULL OR json_valid(extra_json)),
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    UNIQUE (ab_id, peer_id),
    UNIQUE (ab_id, id)
);

CREATE INDEX idx_ab_peers_peer_id ON address_book_peers (peer_id);

CREATE TABLE address_book_peer_tags (
    ab_id      TEXT NOT NULL,
    ab_peer_id TEXT NOT NULL,
    tag_id     TEXT NOT NULL,
    PRIMARY KEY (ab_peer_id, tag_id),
    FOREIGN KEY (ab_id, ab_peer_id) REFERENCES address_book_peers(ab_id, id) ON DELETE CASCADE,
    FOREIGN KEY (ab_id, tag_id) REFERENCES address_book_tags(ab_id, id) ON DELETE CASCADE
);

-- 6. Access Tokens
CREATE TABLE access_tokens (
    id               TEXT PRIMARY KEY NOT NULL,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash       TEXT NOT NULL UNIQUE,
    scope            TEXT NOT NULL CHECK (scope IN ('client', 'admin_refresh', 'admin_pat')),
    peer_id          TEXT NULL,
    device_uuid      BLOB NULL,
    device_info_json TEXT NULL CHECK (device_info_json IS NULL OR json_valid(device_info_json)),
    family_id        TEXT NULL,
    replaced_by_id   TEXT NULL,
    created_ip       TEXT NULL,
    last_used_at     INTEGER NULL,
    expires_at       INTEGER NOT NULL,
    revoked_at       INTEGER NULL,
    created_at       INTEGER NOT NULL
);

CREATE INDEX idx_access_tokens_user_revoked ON access_tokens (user_id, revoked_at);
CREATE INDEX idx_access_tokens_user_device ON access_tokens (user_id, device_uuid);
CREATE INDEX idx_access_tokens_family ON access_tokens (family_id);
CREATE INDEX idx_access_tokens_expires ON access_tokens (expires_at);

-- 7. OIDC & System Settings
CREATE TABLE oidc_providers (
    id                TEXT PRIMARY KEY NOT NULL,
    name              TEXT NOT NULL UNIQUE,
    issuer_url        TEXT NOT NULL,
    client_id         TEXT NOT NULL,
    client_secret_enc TEXT NOT NULL,
    scopes            TEXT NULL,
    auto_register     INTEGER NOT NULL DEFAULT 0 CHECK (auto_register IN (0, 1)),
    is_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE TABLE user_identities (
    id          TEXT PRIMARY KEY NOT NULL,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    subject     TEXT NOT NULL,
    email       TEXT NULL,
    created_at  INTEGER NOT NULL,
    UNIQUE (provider_id, subject)
);

CREATE TABLE oidc_auth_sessions (
    code_hash         TEXT PRIMARY KEY NOT NULL,
    provider_id       TEXT NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    state             TEXT NOT NULL,
    nonce             TEXT NOT NULL,
    pkce_verifier_enc TEXT NULL,
    peer_id           TEXT NULL,
    device_uuid       BLOB NULL,
    device_info_json  TEXT NULL CHECK (device_info_json IS NULL OR json_valid(device_info_json)),
    resolved_token_id TEXT NULL REFERENCES access_tokens(id) ON DELETE SET NULL,
    expires_at        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL
);

CREATE TABLE system_settings (
    key        TEXT PRIMARY KEY NOT NULL,
    value_json TEXT NULL CHECK (value_json IS NULL OR json_valid(value_json)),
    value_enc  TEXT NULL,
    updated_by TEXT NULL,
    updated_at INTEGER NOT NULL
);

-- 8. Audit Tables (Strictly NO Foreign Keys to devices or users)
CREATE TABLE connection_audits (
    id             TEXT PRIMARY KEY NOT NULL,
    conn_id        TEXT NULL,
    session_id     TEXT NULL,
    relay_uuid     TEXT NULL,
    client_nonce   TEXT NULL,
    source         TEXT NOT NULL CHECK (source IN ('client_report', 'server_relay', 'merged')),
    conn_type      INTEGER NULL,
    action         TEXT NULL,
    source_peer_id TEXT NULL,
    source_name    TEXT NULL,
    source_ip      TEXT NULL,
    target_peer_id TEXT NOT NULL,
    target_hw_uuid BLOB NULL,
    actor_user_id  TEXT NULL,
    relay_mode     TEXT NULL CHECK (relay_mode IS NULL OR relay_mode IN ('p2p', 'relay', 'webrtc', 'unknown')),
    bytes_tx       INTEGER NULL,
    bytes_rx       INTEGER NULL,
    opened_at      INTEGER NOT NULL,
    closed_at      INTEGER NULL,
    duration_ms    INTEGER NULL,
    info_json      TEXT NULL CHECK (info_json IS NULL OR json_valid(info_json))
);

CREATE INDEX idx_conn_audits_conn_id ON connection_audits (conn_id);
CREATE INDEX idx_conn_audits_relay_uuid ON connection_audits (relay_uuid);
CREATE UNIQUE INDEX idx_conn_audits_target_nonce
    ON connection_audits (target_peer_id, client_nonce)
    WHERE client_nonce IS NOT NULL;
CREATE INDEX idx_conn_audits_target_opened ON connection_audits (target_peer_id, opened_at DESC);
CREATE INDEX idx_conn_audits_source_opened ON connection_audits (source_peer_id, opened_at DESC);
CREATE INDEX idx_conn_audits_opened ON connection_audits (opened_at DESC);

CREATE TABLE file_audits (
    id             TEXT PRIMARY KEY NOT NULL,
    conn_id        TEXT NULL,
    client_nonce   TEXT NULL,
    source_peer_id TEXT NULL,
    source_ip      TEXT NULL,
    target_peer_id TEXT NOT NULL,
    target_hw_uuid BLOB NULL,
    actor_user_id  TEXT NULL,
    direction      INTEGER NOT NULL CHECK (direction IN (0, 1)),
    is_file        INTEGER NOT NULL CHECK (is_file IN (0, 1)),
    path           TEXT NOT NULL,
    files_json     TEXT NULL CHECK (files_json IS NULL OR json_valid(files_json)),
    created_at     INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_file_audits_target_nonce
    ON file_audits (target_peer_id, client_nonce)
    WHERE client_nonce IS NOT NULL;
CREATE INDEX idx_file_audits_target_created ON file_audits (target_peer_id, created_at DESC);
CREATE INDEX idx_file_audits_created ON file_audits (created_at DESC);

CREATE TABLE security_audit_logs (
    id             TEXT PRIMARY KEY NOT NULL,
    event_type     TEXT NOT NULL,
    actor_user_id  TEXT NULL,
    actor_username TEXT NULL,
    actor_ip       TEXT NULL,
    target_type    TEXT NULL,
    target_id      TEXT NULL,
    metadata_json  TEXT NULL CHECK (metadata_json IS NULL OR json_valid(metadata_json)),
    created_at     INTEGER NOT NULL
);

CREATE INDEX idx_security_audit_created ON security_audit_logs (created_at DESC);
CREATE INDEX idx_security_audit_type_created ON security_audit_logs (event_type, created_at DESC);
