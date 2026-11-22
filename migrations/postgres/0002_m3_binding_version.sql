-- CinderDesk PostgreSQL Migration 0002: Peer ID Binding Version
-- Monotonically increments whenever an existing device row is reassigned to a different
-- public `peer_id`, allowing live presence snapshots, SSE authorization, and delayed
-- presence flushes to bind strictly to `(device_id, peer_id, peer_id_binding_version)`.

ALTER TABLE devices ADD COLUMN peer_id_binding_version BIGINT NOT NULL DEFAULT 1;
