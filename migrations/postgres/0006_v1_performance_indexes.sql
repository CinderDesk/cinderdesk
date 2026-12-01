-- CinderDesk PostgreSQL v1.0.0 Performance & Housekeeping Indexes (PERF-01 / PERF-02 / PERF-03)
-- Idempotent (`IF NOT EXISTS`) so fresh installs and legacy upgrades converge cleanly.

-- 1. User OIDC identities lookup by user_id
CREATE INDEX IF NOT EXISTS idx_user_identities_user_id
    ON user_identities (user_id);

-- 2. Device group ACL reverse lookup by principal
CREATE INDEX IF NOT EXISTS idx_device_group_acls_principal
    ON device_group_acls (principal_type, principal_id);

-- 3. Shared address book ACL lookups (by principal and by ab_id)
CREATE INDEX IF NOT EXISTS idx_ab_rules_principal_lookup
    ON address_book_rules (principal_type, principal_id);
CREATE INDEX IF NOT EXISTS idx_ab_rules_ab_id
    ON address_book_rules (ab_id);

-- 4. Address book peer-tag composite FK / page-scoped lookups
CREATE INDEX IF NOT EXISTS idx_ab_peer_tags_ab_tag
    ON address_book_peer_tags (ab_id, tag_id);
CREATE INDEX IF NOT EXISTS idx_ab_peer_tags_ab_peer
    ON address_book_peer_tags (ab_id, ab_peer_id);

-- 5. OIDC auth session FK indexes (eliminates seq scans during ON DELETE SET NULL / CASCADE)
CREATE INDEX IF NOT EXISTS idx_oidc_auth_sessions_resolved_token
    ON oidc_auth_sessions (resolved_token_id)
    WHERE resolved_token_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oidc_auth_sessions_provider
    ON oidc_auth_sessions (provider_id);

-- 6. Address book owner lookup (personal & shared)
CREATE INDEX IF NOT EXISTS idx_address_books_owner_user
    ON address_books (owner_user_id)
    WHERE owner_user_id IS NOT NULL;

-- 7. Pruner split-predicate partial indexes (eliminates OR-driven seq scans)
CREATE INDEX IF NOT EXISTS idx_access_tokens_scope_revoked
    ON access_tokens (scope, revoked_at)
    WHERE revoked_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_conn_audits_unclosed_opened
    ON connection_audits (opened_at)
    WHERE closed_at IS NULL;

-- 8. Composite audit keyset/export sort indexes `(time DESC, id DESC)`
CREATE INDEX IF NOT EXISTS idx_conn_audits_opened_id
    ON connection_audits (opened_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_conn_audits_target_opened_id
    ON connection_audits (target_peer_id, opened_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_file_audits_created_id
    ON file_audits (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_file_audits_target_created_id
    ON file_audits (target_peer_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_created_id
    ON security_audit_logs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_type_created_id
    ON security_audit_logs (event_type, created_at DESC, id DESC);

-- 9. Functional index for audit-to-user joins (`LEFT JOIN users u ON u.id::text = a.actor_user_id`)
CREATE INDEX IF NOT EXISTS idx_users_id_text
    ON users ((id::text));

-- 10. Drop 6 redundant single-column/prefix audit indexes from 0001 completely superseded above
DROP INDEX IF EXISTS idx_conn_audits_opened;
DROP INDEX IF EXISTS idx_conn_audits_target_opened;
DROP INDEX IF EXISTS idx_file_audits_created;
DROP INDEX IF EXISTS idx_file_audits_target_created;
DROP INDEX IF EXISTS idx_security_audit_created;
DROP INDEX IF EXISTS idx_security_audit_type_created;
