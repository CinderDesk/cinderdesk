-- v1.1.1: Backfill historical unclosed pre-auth `action = 'new'` rows and zombie unclosed
-- `client_report` rows left open by host restarts/crashes prior to automatic sealing.

-- 1. Seal pre-auth `action = 'new'` rows whose matching `(target_peer_id, conn_id)`
--    already has a closed `client_report` row within the 180-second handshake window.
UPDATE connection_audits AS a
SET closed_at = sub.max_closed_at
FROM (
    SELECT a2.id, MAX(c.closed_at) AS max_closed_at
    FROM connection_audits a2
    INNER JOIN connection_audits c
      ON c.source = 'client_report'
     AND c.target_peer_id = a2.target_peer_id
     AND c.conn_id = a2.conn_id
     AND c.closed_at IS NOT NULL
     AND c.opened_at >= a2.opened_at - INTERVAL '5 seconds'
     AND c.opened_at <= a2.opened_at + INTERVAL '180 seconds'
    WHERE a2.source = 'client_report'
      AND a2.action = 'new'
      AND (a2.session_id IS NULL OR a2.session_id = '' OR a2.session_id = '0')
      AND a2.closed_at IS NULL
    GROUP BY a2.id
) AS sub
WHERE a.id = sub.id;

-- 2. Seal remaining orphan pre-auth `action = 'new'` rows older than 10 minutes.
UPDATE connection_audits
SET closed_at = opened_at
WHERE source = 'client_report'
  AND action = 'new'
  AND (session_id IS NULL OR session_id = '' OR session_id = '0')
  AND closed_at IS NULL
  AND opened_at < NOW() - INTERVAL '10 minutes';

-- 3. Seal unclosed `client_report` rows superseded by a host `conn_id` reset (>60s later)
--    or older than 24 hours.
UPDATE connection_audits AS a
SET closed_at = COALESCE(
    (
        SELECT MIN(later.opened_at)
        FROM connection_audits later
        WHERE later.source = 'client_report'
          AND later.target_peer_id = a.target_peer_id
          AND later.opened_at > a.opened_at + INTERVAL '60 seconds'
          AND later.conn_id IS NOT NULL
          AND later.conn_id ~ '^[0-9]+$'
          AND CAST(later.conn_id AS BIGINT) < CAST(a.conn_id AS BIGINT)
    ),
    NOW()
)
WHERE a.source = 'client_report'
  AND a.closed_at IS NULL
  AND (
      (
          a.conn_id IS NOT NULL
          AND a.conn_id ~ '^[0-9]+$'
          AND EXISTS (
              SELECT 1
              FROM connection_audits later
              WHERE later.source = 'client_report'
                AND later.target_peer_id = a.target_peer_id
                AND later.opened_at > a.opened_at + INTERVAL '60 seconds'
                AND later.conn_id IS NOT NULL
                AND later.conn_id ~ '^[0-9]+$'
                AND CAST(later.conn_id AS BIGINT) < CAST(a.conn_id AS BIGINT)
          )
      )
      OR a.opened_at < NOW() - INTERVAL '24 hours'
  );
