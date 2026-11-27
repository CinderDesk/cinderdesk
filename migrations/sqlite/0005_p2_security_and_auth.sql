-- CinderDesk Phase 2 (v0.5) Frozen Incremental Migration (SQLite 0005)
-- All timestamps are UTC epoch milliseconds (INTEGER); tokens & challenges use 64-char lowercase hex SHA-256.

-- 1. Users: password rotation, TOTP pending/anti-replay, cross-surface MFA lockout
ALTER TABLE users ADD COLUMN must_change_password     INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1));
ALTER TABLE users ADD COLUMN password_changed_at      INTEGER NULL;
ALTER TABLE users ADD COLUMN totp_pending_secret_enc  TEXT NULL;
ALTER TABLE users ADD COLUMN totp_pending_setup_id    TEXT NULL;
ALTER TABLE users ADD COLUMN totp_pending_expires_at  INTEGER NULL;
ALTER TABLE users ADD COLUMN totp_last_used_step      INTEGER NULL;
ALTER TABLE users ADD COLUMN mfa_failed_attempts      INTEGER NOT NULL DEFAULT 0 CHECK (mfa_failed_attempts >= 0);
ALTER TABLE users ADD COLUMN mfa_locked_until         INTEGER NULL;

-- 2. Access Tokens: auth provenance, exact OIDC identity & original family authentication timestamp
ALTER TABLE access_tokens ADD COLUMN auth_method             TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'oidc'));
ALTER TABLE access_tokens ADD COLUMN oidc_identity_id        TEXT NULL REFERENCES user_identities(id) ON DELETE SET NULL;
ALTER TABLE access_tokens ADD COLUMN family_authenticated_at INTEGER NULL;
CREATE INDEX idx_access_tokens_scope_exp     ON access_tokens (scope, expires_at);
CREATE INDEX idx_access_tokens_oidc_identity ON access_tokens (oidc_identity_id) WHERE oidc_identity_id IS NOT NULL;

-- 3. Auth Challenges: opaque CSPRNG server-stored single-use challenges (strictly separate from Admin JWT)
CREATE TABLE auth_challenges (
    id                     TEXT PRIMARY KEY NOT NULL,
    purpose                TEXT NOT NULL CHECK (purpose IN ('web_mfa', 'web_force_pw_change', 'client_tfa')),
    token_hash             TEXT NOT NULL UNIQUE,
    user_id                TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expected_token_version INTEGER NOT NULL,
    peer_id                TEXT NULL,        -- client_tfa: nullable client-reported peer ID
    device_uuid            BLOB NULL,        -- client_tfa: client-reported device UUID bytes
    device_info_json       TEXT NULL CHECK (device_info_json IS NULL OR json_valid(device_info_json)),
    expires_at             INTEGER NOT NULL, -- UTC epoch ms
    consumed_at            INTEGER NULL,     -- UTC epoch ms; NULL until atomically consumed
    created_at             INTEGER NOT NULL  -- UTC epoch ms
);
CREATE INDEX idx_auth_challenges_user_active ON auth_challenges (user_id, consumed_at);
CREATE INDEX idx_auth_challenges_expires     ON auth_challenges (expires_at);

-- 4. OIDC Auth Sessions: primary key remains `code_hash` (NO `id` column!)
ALTER TABLE oidc_auth_sessions ADD COLUMN flow_purpose                    TEXT NOT NULL DEFAULT 'client_login' CHECK (flow_purpose IN ('web_login', 'client_login', 'account_link'));
ALTER TABLE oidc_auth_sessions ADD COLUMN browser_nonce_hash              TEXT NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN link_user_id                    TEXT NULL REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE oidc_auth_sessions ADD COLUMN link_expected_token_version     INTEGER NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN link_refresh_family_id          TEXT NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN status                          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'authorized', 'failed', 'consumed'));
ALTER TABLE oidc_auth_sessions ADD COLUMN resolved_user_id                TEXT NULL REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN resolved_identity_id            TEXT NULL REFERENCES user_identities(id) ON DELETE SET NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN resolved_expected_token_version INTEGER NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN error_message                   TEXT NULL;
ALTER TABLE oidc_auth_sessions ADD COLUMN consumed_at                     INTEGER NULL;

UPDATE oidc_auth_sessions
   SET status = 'failed', error_message = 'invalidated during v0.5 schema upgrade'
 WHERE status = 'pending';

CREATE UNIQUE INDEX idx_oidc_auth_sessions_active_state  ON oidc_auth_sessions (state) WHERE status = 'pending';
CREATE INDEX        idx_oidc_auth_sessions_state_lookup  ON oidc_auth_sessions (state);
CREATE INDEX        idx_oidc_auth_sessions_expires       ON oidc_auth_sessions (expires_at);
CREATE INDEX        idx_oidc_auth_sessions_resolved_user ON oidc_auth_sessions (resolved_user_id);

-- 5. Audit Pruner Indexes & Upgrade-Safe Retention Initialization (for operational DBs with existing data)
CREATE INDEX idx_conn_audits_closed_at ON connection_audits (closed_at) WHERE closed_at IS NOT NULL;

INSERT OR IGNORE INTO system_settings (key, value_json, updated_by, updated_at)
SELECT 'audit.retention_days', '0', 'migration:0005', CAST(strftime('%s', 'now') AS INTEGER) * 1000
 WHERE EXISTS (SELECT 1 FROM users LIMIT 1)
    OR EXISTS (SELECT 1 FROM devices LIMIT 1)
    OR EXISTS (SELECT 1 FROM connection_audits LIMIT 1)
    OR EXISTS (SELECT 1 FROM file_audits LIMIT 1)
    OR EXISTS (SELECT 1 FROM security_audit_logs LIMIT 1);
