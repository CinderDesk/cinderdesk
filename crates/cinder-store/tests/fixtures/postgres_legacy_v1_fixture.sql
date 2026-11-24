-- Sanitized legacy PostgreSQL v1 fixture (schema version 1: 0001_initial_schema.sql,
-- prior to 0002_m3_binding_version.sql).
-- Shared logical dataset paired 1:1 with `sqlite_legacy_v1_fixture.sql`.

INSERT INTO users (
    id, username, username_norm, email, email_norm, display_name,
    password_hash, role, is_active, totp_enabled, token_version, created_at, updated_at
) VALUES
    (
        '01900000-0000-7000-8000-000000000001'::uuid,
        'legacy_admin', 'legacy_admin', 'admin@fixture.invalid', 'admin@fixture.invalid', 'Legacy Admin',
        NULL, 'admin', TRUE, FALSE, 1, '2024-03-09T16:00:00Z'::timestamptz, '2024-03-09T16:00:00Z'::timestamptz
    ),
    (
        '01900000-0000-7000-8000-000000000002'::uuid,
        'legacy_user', 'legacy_user', 'user@fixture.invalid', 'user@fixture.invalid', 'Legacy Operator',
        NULL, 'user', TRUE, FALSE, 2, '2024-03-09T16:00:00Z'::timestamptz, '2024-03-09T16:00:00Z'::timestamptz
    );

INSERT INTO device_groups (id, name, name_norm, note, created_at, updated_at) VALUES
    (
        '01900000-0000-7000-8000-000000000010'::uuid,
        'Legacy Lab Group', 'legacy lab group', 'Sanitized v1 device group',
        '2024-03-09T16:00:00Z'::timestamptz, '2024-03-09T16:00:00Z'::timestamptz
    );

INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES
    (
        '01900000-0000-7000-8000-000000000011'::uuid,
        '01900000-0000-7000-8000-000000000010'::uuid,
        'user',
        '01900000-0000-7000-8000-000000000002'::uuid,
        'ro'
    );

INSERT INTO devices (
    id, peer_id, hw_uuid, pk, owner_user_id, device_group_id,
    alias, hostname, platform, last_ip, mac_address, status, last_seen_at, created_at, updated_at
) VALUES
    (
        '01900000-0000-7000-8000-000000000101'::uuid,
        '700000001',
        '\x68772d6c65676163792d3031'::bytea,
        '\x1111111111111111111111111111111111111111111111111111111111111111'::bytea,
        '01900000-0000-7000-8000-000000000002'::uuid,
        NULL,
        'Workstation Alpha',
        'legacy-ws-01',
        'Linux',
        '198.51.100.11',
        'aa:bb:cc:00:00:01',
        'approved',
        '2024-03-09T16:01:40Z'::timestamptz,
        '2024-03-09T16:00:00Z'::timestamptz,
        '2024-03-09T16:01:40Z'::timestamptz
    ),
    (
        '01900000-0000-7000-8000-000000000102'::uuid,
        '700000002',
        '\x68772d6c65676163792d3032'::bytea,
        '\x2222222222222222222222222222222222222222222222222222222222222222'::bytea,
        NULL,
        '01900000-0000-7000-8000-000000000010'::uuid,
        'Lab Runner Beta',
        'legacy-lab-02',
        'Windows',
        '198.51.100.12',
        'aa:bb:cc:00:00:02',
        'approved',
        '2024-03-09T16:03:20Z'::timestamptz,
        '2024-03-09T16:00:00Z'::timestamptz,
        '2024-03-09T16:03:20Z'::timestamptz
    ),
    (
        '01900000-0000-7000-8000-000000000103'::uuid,
        '700000003',
        '\x68772d6c65676163792d3033'::bytea,
        '\x3333333333333333333333333333333333333333333333333333333333333333'::bytea,
        '01900000-0000-7000-8000-000000000001'::uuid,
        NULL,
        'Admin Vault Gamma',
        'legacy-admin-03',
        'macOS',
        '198.51.100.13',
        'aa:bb:cc:00:00:03',
        'approved',
        '2024-03-09T16:05:00Z'::timestamptz,
        '2024-03-09T16:00:00Z'::timestamptz,
        '2024-03-09T16:05:00Z'::timestamptz
    );

INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at) VALUES
    (
        '01900000-0000-7000-8000-000000000020'::uuid,
        'shared',
        '01900000-0000-7000-8000-000000000001'::uuid,
        'Legacy Fleet Ops',
        'Sanitized v1 shared address book',
        '2024-03-09T16:00:00Z'::timestamptz,
        '2024-03-09T16:00:00Z'::timestamptz
    );

INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES
    (
        '01900000-0000-7000-8000-000000000021'::uuid,
        '01900000-0000-7000-8000-000000000020'::uuid,
        'user',
        '01900000-0000-7000-8000-000000000002'::uuid,
        1
    );

INSERT INTO address_book_tags (id, ab_id, name, color, created_at) VALUES
    ('01900000-0000-7000-8000-000000000201'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, 'prod', 4280391411, '2024-03-09T16:00:00Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000202'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, 'db',   4283215696, '2024-03-09T16:00:00Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000203'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, 'edge', 4294940672, '2024-03-09T16:00:00Z'::timestamptz);

INSERT INTO address_book_peers (
    id, ab_id, peer_id, alias, hostname, platform, force_always_relay, created_at, updated_at
) VALUES
    ('01900000-0000-7000-8000-000000000301'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, '700000001', 'Alpha',   'legacy-ws-01',    'Linux',   FALSE, '2024-03-09T16:00:00.001Z'::timestamptz, '2024-03-09T16:00:00.001Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000302'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, '700000002', 'Beta',    'legacy-lab-02',   'Windows', FALSE, '2024-03-09T16:00:00.002Z'::timestamptz, '2024-03-09T16:00:00.002Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000303'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, '700000003', 'Gamma',   'legacy-admin-03', 'macOS',   TRUE,  '2024-03-09T16:00:00.003Z'::timestamptz, '2024-03-09T16:00:00.003Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000304'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, '700000004', 'Delta',   'legacy-edge-04',  'Linux',   FALSE, '2024-03-09T16:00:00.004Z'::timestamptz, '2024-03-09T16:00:00.004Z'::timestamptz),
    ('01900000-0000-7000-8000-000000000305'::uuid, '01900000-0000-7000-8000-000000000020'::uuid, '700000005', 'Epsilon', 'legacy-edge-05',  'Linux',   FALSE, '2024-03-09T16:00:00.005Z'::timestamptz, '2024-03-09T16:00:00.005Z'::timestamptz);

INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id) VALUES
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000301'::uuid, '01900000-0000-7000-8000-000000000201'::uuid),
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000301'::uuid, '01900000-0000-7000-8000-000000000202'::uuid),
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000302'::uuid, '01900000-0000-7000-8000-000000000203'::uuid),
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000303'::uuid, '01900000-0000-7000-8000-000000000201'::uuid),
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000304'::uuid, '01900000-0000-7000-8000-000000000202'::uuid),
    ('01900000-0000-7000-8000-000000000020'::uuid, '01900000-0000-7000-8000-000000000304'::uuid, '01900000-0000-7000-8000-000000000203'::uuid);
