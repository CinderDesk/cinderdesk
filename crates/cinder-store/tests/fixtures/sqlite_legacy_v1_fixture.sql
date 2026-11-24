-- Sanitized legacy SQLite v1 fixture (schema version 1: 0001_initial_schema.sql,
-- prior to 0002/0003/0004 migrations including `binding_version` and HTTP telemetry split).
-- Shared logical dataset paired 1:1 with `postgres_legacy_v1_fixture.sql`.

INSERT INTO users (
    id, username, username_norm, email, email_norm, display_name,
    password_hash, role, is_active, totp_enabled, token_version, created_at, updated_at
) VALUES
    (
        '01900000-0000-7000-8000-000000000001',
        'legacy_admin', 'legacy_admin', 'admin@fixture.invalid', 'admin@fixture.invalid', 'Legacy Admin',
        NULL, 'admin', 1, 0, 1, 1710000000000, 1710000000000
    ),
    (
        '01900000-0000-7000-8000-000000000002',
        'legacy_user', 'legacy_user', 'user@fixture.invalid', 'user@fixture.invalid', 'Legacy Operator',
        NULL, 'user', 1, 0, 2, 1710000000000, 1710000000000
    );

INSERT INTO device_groups (id, name, name_norm, note, created_at, updated_at) VALUES
    (
        '01900000-0000-7000-8000-000000000010',
        'Legacy Lab Group', 'legacy lab group', 'Sanitized v1 device group',
        1710000000000, 1710000000000
    );

INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission) VALUES
    (
        '01900000-0000-7000-8000-000000000011',
        '01900000-0000-7000-8000-000000000010',
        'user',
        '01900000-0000-7000-8000-000000000002',
        'ro'
    );

INSERT INTO devices (
    id, peer_id, hw_uuid, pk, owner_user_id, device_group_id,
    alias, hostname, platform, last_ip, mac_address, status, last_seen_at, created_at, updated_at
) VALUES
    (
        '01900000-0000-7000-8000-000000000101',
        '700000001',
        X'68772D6C65676163792D3031',
        X'1111111111111111111111111111111111111111111111111111111111111111',
        '01900000-0000-7000-8000-000000000002',
        NULL,
        'Workstation Alpha',
        'legacy-ws-01',
        'Linux',
        '198.51.100.11',
        'aa:bb:cc:00:00:01',
        'approved',
        1710000100000,
        1710000000000,
        1710000100000
    ),
    (
        '01900000-0000-7000-8000-000000000102',
        '700000002',
        X'68772D6C65676163792D3032',
        X'2222222222222222222222222222222222222222222222222222222222222222',
        NULL,
        '01900000-0000-7000-8000-000000000010',
        'Lab Runner Beta',
        'legacy-lab-02',
        'Windows',
        '198.51.100.12',
        'aa:bb:cc:00:00:02',
        'approved',
        1710000200000,
        1710000000000,
        1710000200000
    ),
    (
        '01900000-0000-7000-8000-000000000103',
        '700000003',
        X'68772D6C65676163792D3033',
        X'3333333333333333333333333333333333333333333333333333333333333333',
        '01900000-0000-7000-8000-000000000001',
        NULL,
        'Admin Vault Gamma',
        'legacy-admin-03',
        'macOS',
        '198.51.100.13',
        'aa:bb:cc:00:00:03',
        'approved',
        1710000300000,
        1710000000000,
        1710000300000
    );

INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at) VALUES
    (
        '01900000-0000-7000-8000-000000000020',
        'shared',
        '01900000-0000-7000-8000-000000000001',
        'Legacy Fleet Ops',
        'Sanitized v1 shared address book',
        1710000000000,
        1710000000000
    );

INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule) VALUES
    (
        '01900000-0000-7000-8000-000000000021',
        '01900000-0000-7000-8000-000000000020',
        'user',
        '01900000-0000-7000-8000-000000000002',
        1
    );

INSERT INTO address_book_tags (id, ab_id, name, color, created_at) VALUES
    ('01900000-0000-7000-8000-000000000201', '01900000-0000-7000-8000-000000000020', 'prod', 4280391411, 1710000000000),
    ('01900000-0000-7000-8000-000000000202', '01900000-0000-7000-8000-000000000020', 'db',   4283215696, 1710000000000),
    ('01900000-0000-7000-8000-000000000203', '01900000-0000-7000-8000-000000000020', 'edge', 4294940672, 1710000000000);

INSERT INTO address_book_peers (
    id, ab_id, peer_id, alias, hostname, platform, force_always_relay, created_at, updated_at
) VALUES
    ('01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000020', '700000001', 'Alpha',   'legacy-ws-01',    'Linux',   0, 1710000000001, 1710000000001),
    ('01900000-0000-7000-8000-000000000302', '01900000-0000-7000-8000-000000000020', '700000002', 'Beta',    'legacy-lab-02',   'Windows', 0, 1710000000002, 1710000000002),
    ('01900000-0000-7000-8000-000000000303', '01900000-0000-7000-8000-000000000020', '700000003', 'Gamma',   'legacy-admin-03', 'macOS',   1, 1710000000003, 1710000000003),
    ('01900000-0000-7000-8000-000000000304', '01900000-0000-7000-8000-000000000020', '700000004', 'Delta',   'legacy-edge-04',  'Linux',   0, 1710000000004, 1710000000004),
    ('01900000-0000-7000-8000-000000000305', '01900000-0000-7000-8000-000000000020', '700000005', 'Epsilon', 'legacy-edge-05',  'Linux',   0, 1710000000005, 1710000000005);

INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id) VALUES
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000201'),
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000202'),
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000302', '01900000-0000-7000-8000-000000000203'),
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000303', '01900000-0000-7000-8000-000000000201'),
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000304', '01900000-0000-7000-8000-000000000202'),
    ('01900000-0000-7000-8000-000000000020', '01900000-0000-7000-8000-000000000304', '01900000-0000-7000-8000-000000000203');
