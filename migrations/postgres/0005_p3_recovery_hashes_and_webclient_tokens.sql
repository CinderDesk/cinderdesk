-- CinderDesk Phase 3 (v1.0): TOTP recovery code one-way salted hashes + WebClient scoped tokens

-- 1. Users: one-way salted hashes for TOTP recovery codes
ALTER TABLE users
    ADD COLUMN totp_recovery_codes_hashes JSONB NULL;

-- 2. Access Tokens: native vs webclient discrimination + HTTP-issue-time immutable target device binding
ALTER TABLE access_tokens
    ADD COLUMN client_kind TEXT NOT NULL DEFAULT 'native'
    CHECK (client_kind IN ('native', 'webclient'));

ALTER TABLE access_tokens
    ADD COLUMN bound_target_peer_id VARCHAR(100) NULL;

ALTER TABLE access_tokens
    ADD COLUMN bound_target_device_id UUID NULL;

ALTER TABLE access_tokens
    ADD COLUMN bound_target_binding_version BIGINT NULL;

ALTER TABLE access_tokens
    ADD CONSTRAINT chk_access_tokens_webclient_invariants CHECK (
        (
            client_kind = 'native'
            AND bound_target_peer_id IS NULL
            AND bound_target_device_id IS NULL
            AND bound_target_binding_version IS NULL
        )
        OR (
            client_kind = 'webclient'
            AND scope = 'client'
            AND family_id IS NOT NULL
            AND bound_target_peer_id IS NOT NULL
            AND bound_target_device_id IS NOT NULL
            AND bound_target_binding_version IS NOT NULL
        )
    );

CREATE INDEX idx_access_tokens_webclient_family
    ON access_tokens (user_id, family_id)
    WHERE client_kind = 'webclient' AND revoked_at IS NULL;
