-- Per-user encrypted WebClient saved device connection passwords (XChaCha20-Poly1305 via MasterKey).
CREATE TABLE IF NOT EXISTS user_device_credentials (
    id           TEXT    PRIMARY KEY,
    user_id      TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_id      TEXT    NOT NULL,
    password_enc TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (user_id, peer_id)
);

CREATE INDEX IF NOT EXISTS idx_user_device_credentials_user_peer
    ON user_device_credentials (user_id, peer_id);
