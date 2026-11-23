use crate::error::StoreError;
use crate::models::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, Page, UpdateAbPeerInput,
    User,
};
use crate::sqlite::{SqliteStore, is_unique_violation, now_ms};
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use std::collections::HashMap;
use uuid::Uuid;

const DEFAULT_TAG_COLOR: i64 = 4_280_391_411;

#[derive(Debug)]
struct AbProfileRow {
    guid: String,
    name: String,
    owner: String,
    note: Option<String>,
    rule: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AbProfileRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            guid: row.try_get("guid")?,
            name: row.try_get("name")?,
            owner: row.try_get("owner")?,
            note: row.try_get("note")?,
            rule: row.try_get("rule")?,
        })
    }
}

#[derive(Debug)]
struct AbPeerRow {
    id: String,
    peer_id: String,
    alias: Option<String>,
    username: Option<String>,
    hostname: Option<String>,
    platform: Option<String>,
    password_hash: Option<String>,
    password_enc: Option<String>,
    force_always_relay: i64,
    rdp_port: Option<String>,
    rdp_username: Option<String>,
    note: Option<String>,
    same_server: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AbPeerRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            peer_id: row.try_get("peer_id")?,
            alias: row.try_get("alias")?,
            username: row.try_get("username")?,
            hostname: row.try_get("hostname")?,
            platform: row.try_get("platform")?,
            password_hash: row.try_get("password_hash")?,
            password_enc: row.try_get("password_enc")?,
            force_always_relay: row.try_get("force_always_relay")?,
            rdp_port: row.try_get("rdp_port")?,
            rdp_username: row.try_get("rdp_username")?,
            note: row.try_get("note")?,
            same_server: row.try_get("same_server")?,
        })
    }
}

#[derive(Debug)]
struct AbTagRow {
    name: String,
    color: i64,
}

impl<'r> FromRow<'r, SqliteRow> for AbTagRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            color: row.try_get("color")?,
        })
    }
}

#[derive(Debug)]
struct PeerTagPairRow {
    ab_peer_id: String,
    tag_name: String,
}

impl<'r> FromRow<'r, SqliteRow> for PeerTagPairRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            ab_peer_id: row.try_get("ab_peer_id")?,
            tag_name: row.try_get("tag_name")?,
        })
    }
}

impl SqliteStore {
    /// Returns the user's personal address book GUID, creating one atomically if absent.
    pub async fn get_or_create_personal_ab(&self, user: &User) -> Result<String, StoreError> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = ?",
        )
        .bind(&user.id)
        .fetch_optional(&self.read_pool)
        .await?;
        if let Some((guid,)) = existing {
            return Ok(guid);
        }

        let guid = Uuid::now_v7().to_string();
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let existing_tx: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = ?",
        )
        .bind(&user.id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((existing_guid,)) = existing_tx {
            tx.commit().await?;
            return Ok(existing_guid);
        }

        sqlx::query(
            "INSERT INTO address_books (id, kind, owner_user_id, name, created_at, updated_at)
             VALUES (?, 'personal', ?, 'Personal', ?, ?)",
        )
        .bind(&guid)
        .bind(&user.id)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(guid)
    }

    pub async fn list_shared_ab_profiles(
        &self,
        user: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookProfile>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        let (total,): (i64,) = sqlx::query_as(
            "SELECT COUNT(DISTINCT ab.id)
             FROM address_books ab
             INNER JOIN address_book_rules r ON r.ab_id = ab.id
             WHERE ab.kind = 'shared'
               AND (
                   r.principal_type = 'everyone'
                   OR (r.principal_type = 'user' AND r.principal_id = ?)
                   OR (r.principal_type = 'user_group' AND r.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                   ))
               )",
        )
        .bind(&user.id)
        .bind(&user.id)
        .fetch_one(&self.read_pool)
        .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let rows: Vec<AbProfileRow> = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, COALESCE(u.username, '') AS owner, ab.note,
                    COALESCE(
                        MAX(CASE WHEN r.principal_type = 'user' THEN r.rule END),
                        MAX(CASE WHEN r.principal_type = 'user_group' THEN r.rule END),
                        MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END)
                    ) AS rule
             FROM address_books ab
             INNER JOIN address_book_rules r ON r.ab_id = ab.id
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.kind = 'shared'
               AND (
                   r.principal_type = 'everyone'
                   OR (r.principal_type = 'user' AND r.principal_id = ?)
                   OR (r.principal_type = 'user_group' AND r.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                   ))
               )
             GROUP BY ab.id, ab.name, u.username, ab.note
             ORDER BY ab.name ASC, ab.id ASC
             LIMIT ? OFFSET ?",
        )
        .bind(&user.id)
        .bind(&user.id)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.read_pool)
        .await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows
                .into_iter()
                .map(|r| AddressBookProfile {
                    guid: r.guid,
                    name: r.name,
                    owner: r.owner,
                    note: r.note,
                    rule: r.rule as i32,
                })
                .collect(),
        })
    }

    /// Checks whether `user` can access address book `ab_guid`, returning effective permission
    /// (`1 = ro, 2 = rw, 3 = full`) or `Forbidden` / `NotFound`.
    pub async fn authorize_ab_access(&self, user: &User, ab_guid: &str) -> Result<i32, StoreError> {
        let ab: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
                .fetch_optional(&self.read_pool)
                .await?;
        let Some((kind, owner_user_id)) = ab else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };

        if kind == "personal" {
            if owner_user_id.as_deref() == Some(user.id.as_str()) {
                return Ok(3);
            }
            return Err(StoreError::Forbidden(
                "cannot access another user's personal address book".to_owned(),
            ));
        }

        if owner_user_id.as_deref() == Some(user.id.as_str()) || user.is_admin() {
            return Ok(3);
        }

        // RustDesk shared address book authorization precedence: User > UserGroup > Everyone.
        let rule: Option<(Option<i64>,)> = sqlx::query_as(
            "SELECT COALESCE(
                 MAX(CASE WHEN principal_type = 'user' THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )
             FROM address_book_rules
             WHERE ab_id = ?
               AND (
                   principal_type = 'everyone'
                   OR (principal_type = 'user' AND principal_id = ?)
                   OR (principal_type = 'user_group' AND principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                   ))
               )",
        )
        .bind(ab_guid)
        .bind(&user.id)
        .bind(&user.id)
        .fetch_optional(&self.read_pool)
        .await?;

        match rule.and_then(|(r,)| r) {
            Some(r) if r >= 1 => Ok(r as i32),
            _ => Err(StoreError::Forbidden(
                "no permission to access address book".to_owned(),
            )),
        }
    }

    pub async fn list_ab_peers(
        &self,
        user: &User,
        ab_guid: &str,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookPeer>, StoreError> {
        let _ = self.authorize_ab_access(user, ab_guid).await?;

        let pagination = crate::resolve_pagination(current, page_size, 200);

        let (total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM address_book_peers WHERE ab_id = ?")
                .bind(ab_guid)
                .fetch_one(&self.read_pool)
                .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        // F14: For same-server peers, prefer fresh device telemetry (`devices.os_username`,
        // `devices.hostname`, `devices.platform`) while falling back to the AB copy when absent;
        // user-managed `alias`, `note`, and `tags` always remain authoritative in the AB.
        let rows: Vec<AbPeerRow> = sqlx::query_as(
            "SELECT p.id, p.peer_id, p.alias,
                    COALESCE(NULLIF(d.os_username, ''), p.username) AS username,
                    COALESCE(NULLIF(d.hostname, ''), p.hostname) AS hostname,
                    COALESCE(NULLIF(d.platform, ''), p.platform) AS platform,
                    p.password_hash, p.password_enc, p.force_always_relay,
                    p.rdp_port, p.rdp_username, p.note,
                    (d.id IS NOT NULL) AS same_server
             FROM address_book_peers p
             LEFT JOIN devices d ON d.peer_id = p.peer_id
             WHERE p.ab_id = ?
             ORDER BY p.created_at ASC, p.peer_id ASC
             LIMIT ? OFFSET ?",
        )
        .bind(ab_guid)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.read_pool)
        .await?;

        let mut tags_by_peer: HashMap<String, Vec<String>> = HashMap::new();
        if !rows.is_empty() {
            let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
                "SELECT pt.ab_peer_id, t.name AS tag_name
                 FROM address_book_peer_tags pt
                 INNER JOIN address_book_tags t ON t.ab_id = pt.ab_id AND t.id = pt.tag_id
                 WHERE pt.ab_id = ",
            );
            qb.push_bind(ab_guid);
            qb.push(" AND pt.ab_peer_id IN (");
            let mut separated = qb.separated(", ");
            for r in &rows {
                separated.push_bind(&r.id);
            }
            separated.push_unseparated(") ORDER BY t.name ASC");

            let tag_pairs: Vec<PeerTagPairRow> =
                qb.build_query_as().fetch_all(&self.read_pool).await?;
            let fetched_rows = tag_pairs.len() as u64;
            self.ab_tag_queries
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.ab_tag_rows_fetched
                .fetch_add(fetched_rows, std::sync::atomic::Ordering::Relaxed);
            metrics::counter!("cinder_store_ab_tag_queries_total").increment(1);
            metrics::counter!("cinder_store_ab_tag_rows_fetched_total").increment(fetched_rows);

            for pair in tag_pairs {
                tags_by_peer
                    .entry(pair.ab_peer_id)
                    .or_default()
                    .push(pair.tag_name);
            }
        }

        let mut data = Vec::with_capacity(rows.len());
        for r in rows {
            // F06: Surface decryption or UTF-8 corruption explicitly instead of silently returning "".
            let password = match r.password_enc.as_deref() {
                Some(enc) if !enc.is_empty() => {
                    let bytes =
                        self.envelope
                            .decrypt("address_book_peers", &r.id, "password_enc", enc)?;
                    String::from_utf8(bytes.to_vec()).map_err(|e| {
                        StoreError::Crypto(format!("decrypted AB password is not UTF-8: {e}"))
                    })?
                }
                _ => String::new(),
            };
            let tags = tags_by_peer.remove(&r.id).unwrap_or_default();
            data.push(AddressBookPeer {
                id: r.id,
                peer_id: r.peer_id,
                alias: r.alias.unwrap_or_default(),
                username: r.username.unwrap_or_default(),
                hostname: r.hostname.unwrap_or_default(),
                platform: r.platform.unwrap_or_default(),
                hash: r.password_hash.unwrap_or_default(),
                password,
                force_always_relay: r.force_always_relay != 0,
                rdp_port: r.rdp_port.unwrap_or_default(),
                rdp_username: r.rdp_username.unwrap_or_default(),
                note: r.note.unwrap_or_default(),
                tags,
                same_server: r.same_server != 0,
            });
        }

        Ok(Page {
            total: total.max(0) as u64,
            data,
        })
    }

    pub async fn add_ab_peer(
        &self,
        user: &User,
        ab_guid: &str,
        input: AddAbPeerInput,
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }
        let peer_id = input.peer_id.trim();
        if peer_id.is_empty() || peer_id.len() > 100 {
            return Err(StoreError::Validation("invalid peer id".to_owned()));
        }

        let row_id = Uuid::now_v7().to_string();
        let now = now_ms();
        let password_enc = match input.password_plain.as_deref().filter(|s| !s.is_empty()) {
            Some(plain) => Some(self.envelope.encrypt(
                "address_book_peers",
                &row_id,
                "password_enc",
                plain.as_bytes(),
            )?),
            None => None,
        };

        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "INSERT INTO address_book_peers (
                id, ab_id, peer_id, alias, username, hostname, platform,
                password_hash, password_enc, force_always_relay, rdp_port,
                rdp_username, note, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&row_id)
        .bind(ab_guid)
        .bind(peer_id)
        .bind(&input.alias)
        .bind(&input.username)
        .bind(&input.hostname)
        .bind(&input.platform)
        .bind(&input.password_hash)
        .bind(&password_enc)
        .bind(i64::from(input.force_always_relay))
        .bind(&input.rdp_port)
        .bind(&input.rdp_username)
        .bind(&input.note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;

        let target_row_id = match res {
            Ok(_) => row_id,
            Err(err) if is_unique_violation(&err) => {
                // Idempotent upsert if the same peer_id is re-added
                let (existing_id,): (String,) = sqlx::query_as(
                    "SELECT id FROM address_book_peers WHERE ab_id = ? AND peer_id = ?",
                )
                .bind(ab_guid)
                .bind(peer_id)
                .fetch_one(&mut *tx)
                .await?;
                existing_id
            }
            Err(err) => return Err(StoreError::Sqlx(err)),
        };

        if !input.tags.is_empty() {
            set_peer_tags_tx(&mut tx, ab_guid, &target_row_id, &input.tags, now).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_ab_peer(
        &self,
        user: &User,
        ab_guid: &str,
        input: UpdateAbPeerInput,
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM address_book_peers WHERE ab_id = ? AND peer_id = ?")
                .bind(ab_guid)
                .bind(&input.peer_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((row_id,)) = existing else {
            return Err(StoreError::NotFound(format!(
                "peer {} in address book {ab_guid}",
                input.peer_id
            )));
        };

        if let Some(alias) = &input.alias {
            sqlx::query("UPDATE address_book_peers SET alias = ?, updated_at = ? WHERE id = ?")
                .bind(alias)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(username) = &input.username {
            sqlx::query("UPDATE address_book_peers SET username = ?, updated_at = ? WHERE id = ?")
                .bind(username)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(hostname) = &input.hostname {
            sqlx::query("UPDATE address_book_peers SET hostname = ?, updated_at = ? WHERE id = ?")
                .bind(hostname)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(platform) = &input.platform {
            sqlx::query("UPDATE address_book_peers SET platform = ?, updated_at = ? WHERE id = ?")
                .bind(platform)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(hash) = &input.password_hash {
            sqlx::query(
                "UPDATE address_book_peers SET password_hash = ?, updated_at = ? WHERE id = ?",
            )
            .bind(hash)
            .bind(now)
            .bind(&row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(plain) = &input.password_plain {
            let enc = if plain.is_empty() {
                None
            } else {
                Some(self.envelope.encrypt(
                    "address_book_peers",
                    &row_id,
                    "password_enc",
                    plain.as_bytes(),
                )?)
            };
            sqlx::query(
                "UPDATE address_book_peers SET password_enc = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&enc)
            .bind(now)
            .bind(&row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(far) = input.force_always_relay {
            sqlx::query(
                "UPDATE address_book_peers SET force_always_relay = ?, updated_at = ? WHERE id = ?",
            )
            .bind(i64::from(far))
            .bind(now)
            .bind(&row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(rdp_port) = &input.rdp_port {
            sqlx::query("UPDATE address_book_peers SET rdp_port = ?, updated_at = ? WHERE id = ?")
                .bind(rdp_port)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(rdp_username) = &input.rdp_username {
            sqlx::query(
                "UPDATE address_book_peers SET rdp_username = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rdp_username)
            .bind(now)
            .bind(&row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(note) = &input.note {
            sqlx::query("UPDATE address_book_peers SET note = ?, updated_at = ? WHERE id = ?")
                .bind(note)
                .bind(now)
                .bind(&row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(tags) = &input.tags {
            set_peer_tags_tx(&mut tx, ab_guid, &row_id, tags, now).await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_ab_peers(
        &self,
        user: &User,
        ab_guid: &str,
        peer_ids: &[String],
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        for pid in peer_ids {
            sqlx::query("DELETE FROM address_book_peers WHERE ab_id = ? AND peer_id = ?")
                .bind(ab_guid)
                .bind(pid)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<Vec<AddressBookTag>, StoreError> {
        let _ = self.authorize_ab_access(user, ab_guid).await?;
        let rows: Vec<AbTagRow> = sqlx::query_as(
            "SELECT name, color FROM address_book_tags WHERE ab_id = ? ORDER BY name ASC",
        )
        .bind(ab_guid)
        .fetch_all(&self.read_pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| AddressBookTag {
                name: r.name,
                color: r.color,
            })
            .collect())
    }

    pub async fn add_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let tag_id = Uuid::now_v7().to_string();
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO address_book_tags (id, ab_id, name, color, created_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(ab_id, name) DO UPDATE SET color = excluded.color",
        )
        .bind(&tag_id)
        .bind(ab_guid)
        .bind(name)
        .bind(color)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn rename_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: &str,
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }
        let new_name = new_name.trim();
        if new_name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        let res = sqlx::query("UPDATE address_book_tags SET name = ? WHERE ab_id = ? AND name = ?")
            .bind(new_name)
            .bind(ab_guid)
            .bind(old_name)
            .execute(&mut *tx)
            .await;
        match res {
            Ok(_) => {
                tx.commit().await?;
                Ok(())
            }
            Err(err) if is_unique_violation(&err) => Err(StoreError::Conflict(format!(
                "tag '{new_name}' already exists"
            ))),
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub async fn update_ab_tag_color(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        sqlx::query("UPDATE address_book_tags SET color = ? WHERE ab_id = ? AND name = ?")
            .bind(color)
            .bind(ab_guid)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
    ) -> Result<(), StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        if perm < 2 {
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        for name in names {
            sqlx::query("DELETE FROM address_book_tags WHERE ab_id = ? AND name = ?")
                .bind(ab_guid)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

async fn set_peer_tags_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ab_guid: &str,
    ab_peer_id: &str,
    tags: &[String],
    now: i64,
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM address_book_peer_tags WHERE ab_id = ? AND ab_peer_id = ?")
        .bind(ab_guid)
        .bind(ab_peer_id)
        .execute(&mut **tx)
        .await?;

    let mut normalized_tags: Vec<&str> = tags
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    normalized_tags.sort_unstable();
    normalized_tags.dedup();

    for tag_name in normalized_tags {
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM address_book_tags WHERE ab_id = ? AND name = ?")
                .bind(ab_guid)
                .bind(tag_name)
                .fetch_optional(&mut **tx)
                .await?;
        let tag_id = match existing {
            Some((id,)) => id,
            None => {
                let new_tag_id = Uuid::now_v7().to_string();
                sqlx::query(
                    "INSERT INTO address_book_tags (id, ab_id, name, color, created_at)
                     VALUES (?, ?, ?, ?, ?)",
                )
                .bind(&new_tag_id)
                .bind(ab_guid)
                .bind(tag_name)
                .bind(DEFAULT_TAG_COLOR)
                .bind(now)
                .execute(&mut **tx)
                .await?;
                new_tag_id
            }
        };

        sqlx::query(
            "INSERT OR IGNORE INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id)
             VALUES (?, ?, ?)",
        )
        .bind(ab_guid)
        .bind(ab_peer_id)
        .bind(&tag_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
