-- CinderDesk SQLite Incremental Migration 0003 (M2 Audit Hardening)
-- Preserves 0001 and 0002 immutability for seamless upgrade of existing databases.

-- F02: Preserve any legacy MAC address stored only in info_json before scrubbing.
UPDATE devices
SET mac_address = json_extract(info_json, '$.mac')
WHERE (mac_address IS NULL OR TRIM(mac_address) = '')
  AND info_json IS NOT NULL
  AND json_valid(info_json)
  AND json_type(info_json) = 'object'
  AND json_type(info_json, '$.mac') = 'text'
  AND TRIM(json_extract(info_json, '$.mac')) != '';

-- F02: Scrub legacy pre-hardening devices.info_json rows to strict hardware/OS allowlist only.
UPDATE devices
SET info_json = (
    SELECT CASE
        WHEN COUNT(*) = 0 THEN NULL
        ELSE json_group_object(
            key,
            CASE WHEN type IN ('object', 'array') THEN json(value) ELSE value END
        )
    END
    FROM json_each(devices.info_json)
    WHERE key IN ('cpu', 'memory', 'os', 'hostname', 'username', 'version', 'serial', 'platform', 'mac')
)
WHERE info_json IS NOT NULL
  AND json_valid(info_json)
  AND json_type(info_json) = 'object';

UPDATE devices
SET info_json = NULL
WHERE info_json IS NOT NULL
  AND (NOT json_valid(info_json) OR json_type(info_json) != 'object');

-- F03: Clear unverified hw_uuid left by pre-F03 unauthenticated HTTP sysinfo on rows that never
-- completed signaling RegisterPk (pk IS NULL) and were not imported from native hbbs (legacy_guid IS NULL).
UPDATE devices
SET hw_uuid = NULL
WHERE pk IS NULL
  AND legacy_guid IS NULL
  AND hw_uuid IS NOT NULL;
