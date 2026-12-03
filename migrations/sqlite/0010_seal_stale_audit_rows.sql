-- v1.1.1: Backfill historical unclosed pre-auth `action = 'new'` rows and zombie unclosed
-- `client_report` rows left open by host restarts/crashes prior to automatic sealing.

-- 1. Seal pre-auth `action = 'new'` rows (`session_id` empty/'0'/NULL) whose matching
--    `(target_peer_id, conn_id)` already has a closed `client_report` row within the
--    180-second handshake window.
UPDATE connection_audits
SET closed_at = (
    SELECT MAX(c.closed_at)
    FROM connection_audits c
    WHERE c.source = 'client_report'
      AND c.target_peer_id = connection_audits.target_peer_id
      AND c.conn_id = connection_audits.conn_id
      AND c.closed_at IS NOT NULL
      AND c.opened_at >= connection_audits.opened_at - 5000
      AND c.opened_at <= connection_audits.opened_at + 180000
)
WHERE source = 'client_report'
  AND action = 'new'
  AND (session_id IS NULL OR session_id = '' OR session_id = '0')
  AND closed_at IS NULL
  AND EXISTS (
      SELECT 1
      FROM connection_audits c
      WHERE c.source = 'client_report'
        AND c.target_peer_id = connection_audits.target_peer_id
        AND c.conn_id = connection_audits.conn_id
        AND c.closed_at IS NOT NULL
        AND c.opened_at >= connection_audits.opened_at - 5000
        AND c.opened_at <= connection_audits.opened_at + 180000
  );

-- 2. Seal remaining orphan pre-auth `action = 'new'` rows older than 10 minutes
--    that never progressed to an authenticated session.
UPDATE connection_audits
SET closed_at = opened_at
WHERE source = 'client_report'
  AND action = 'new'
  AND (session_id IS NULL OR session_id = '' OR session_id = '0')
  AND closed_at IS NULL
  AND opened_at < (CAST(strftime('%s', 'now') AS INTEGER) * 1000 - 600000);

-- 3. Seal unclosed `client_report` rows where the same host subsequently reported a
--    strictly smaller numeric `conn_id` >60s later (proving the host process restarted
--    without sending `action = 'close'`), or rows older than 24 hours.
UPDATE connection_audits
SET closed_at = COALESCE(
    (
        SELECT MIN(later.opened_at)
        FROM connection_audits later
        WHERE later.source = 'client_report'
          AND later.target_peer_id = connection_audits.target_peer_id
          AND later.opened_at > connection_audits.opened_at + 60000
          AND later.conn_id IS NOT NULL
          AND later.conn_id != ''
          AND later.conn_id NOT GLOB '*[^0-9]*'
          AND CAST(later.conn_id AS INTEGER) < CAST(connection_audits.conn_id AS INTEGER)
    ),
    CAST(strftime('%s', 'now') AS INTEGER) * 1000
)
WHERE source = 'client_report'
  AND closed_at IS NULL
  AND (
      (
          conn_id IS NOT NULL
          AND conn_id != ''
          AND conn_id NOT GLOB '*[^0-9]*'
          AND EXISTS (
              SELECT 1
              FROM connection_audits later
              WHERE later.source = 'client_report'
                AND later.target_peer_id = connection_audits.target_peer_id
                AND later.opened_at > connection_audits.opened_at + 60000
                AND later.conn_id IS NOT NULL
                AND later.conn_id != ''
                AND later.conn_id NOT GLOB '*[^0-9]*'
                AND CAST(later.conn_id AS INTEGER) < CAST(connection_audits.conn_id AS INTEGER)
          )
      )
      OR opened_at < (CAST(strftime('%s', 'now') AS INTEGER) * 1000 - 86400000)
  );
