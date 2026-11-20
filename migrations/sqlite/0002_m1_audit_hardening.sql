-- CinderDesk SQLite Incremental Migration 0002 (M1 Audit Hardening)
-- Preserves 0001_initial_schema.sql immutability for seamless upgrade of existing M1 databases.

-- F03: Separate unauthenticated HTTP telemetry observations from signaling-verified identity/IP.
ALTER TABLE devices ADD COLUMN http_last_ip TEXT;
ALTER TABLE devices ADD COLUMN http_last_seen_at INTEGER;

-- F05: Guarantee idempotent server-observed relay session audit persistence across retries/restarts.
CREATE UNIQUE INDEX idx_conn_audits_server_session_unique
    ON connection_audits(session_id)
    WHERE source = 'server_relay' AND session_id IS NOT NULL;

-- F13: Accelerate client-reported connection lifecycle correlation (new -> auth -> close).
CREATE INDEX idx_conn_audits_target_conn_opened
    ON connection_audits(target_peer_id, conn_id, opened_at DESC)
    WHERE source = 'client_report' AND conn_id IS NOT NULL;
