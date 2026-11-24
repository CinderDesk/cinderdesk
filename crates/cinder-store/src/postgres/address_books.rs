use crate::error::StoreError;
use crate::models::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, Page, UpdateAbPeerInput,
    User,
};
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use std::collections::HashMap;
use time::OffsetDateTime;
use uuid::Uuid;

const DEFAULT_TAG_COLOR: i64 = 4_280_391_411;

#[derive(Debug)]
struct PgAbProfileRow {
    guid: Uuid,
    name: String,
    owner: String,
    note: Option<String>,
    rule: i16,
}

impl<'r> FromRow<'r, PgRow> for PgAbProfileRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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
struct PgAbPeerRow {
    id: Uuid,
    peer_id: String,
    alias: Option<String>,
    username: Option<String>,
    hostname: Option<String>,
    platform: Option<String>,
    password_hash: Option<String>,
    password_enc: Option<String>,
    force_always_relay: bool,
    rdp_port: Option<String>,
    rdp_username: Option<String>,
    note: Option<String>,
    same_server: bool,
}

impl<'r> FromRow<'r, PgRow> for PgAbPeerRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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
struct PgAbTagRow {
    name: String,
    color: i64,
}

impl<'r> FromRow<'r, PgRow> for PgAbTagRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            color: row.try_get("color")?,
        })
    }
}

#[derive(Debug)]
struct PgPeerTagPairRow {
    ab_peer_id: Uuid,
    tag_name: String,
}

impl<'r> FromRow<'r, PgRow> for PgPeerTagPairRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            ab_peer_id: row.try_get("ab_peer_id")?,
            tag_name: row.try_get("tag_name")?,
        })
    }
}

impl PgStore {
    pub async fn get_or_create_personal_ab(&self, user: &User) -> Result<String, StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = $1",
        )
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;
        if let Some((guid,)) = existing {
            return Ok(guid.to_string());
        }

        let guid = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO address_books (id, kind, owner_user_id, name, created_at, updated_at)
             VALUES ($1, 'personal', $2, 'Personal', $3, $4)
             ON CONFLICT (owner_user_id) WHERE kind = 'personal' DO NOTHING
             RETURNING id",
        )
        .bind(guid)
        .bind(uid)
        .bind(now)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        if let Some((created_guid,)) = inserted {
            return Ok(created_guid.to_string());
        }

        let (existing_guid,): (Uuid,) = sqlx::query_as(
            "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = $1",
        )
        .bind(uid)
        .fetch_one(&self.pool)
        .await?;
        Ok(existing_guid.to_string())
    }

    pub async fn list_shared_ab_profiles(
        &self,
        user: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookProfile>, StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        let pagination = crate::resolve_pagination(current, page_size, 200);

        let (total,): (i64,) = sqlx::query_as(
            "SELECT COUNT(DISTINCT ab.id)
             FROM address_books ab
             INNER JOIN address_book_rules r ON r.ab_id = ab.id
             WHERE ab.kind = 'shared'
               AND (
                   r.principal_type = 'everyone'
                   OR (r.principal_type = 'user' AND r.principal_id = $1)
                   OR (r.principal_type = 'user_group' AND r.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                   ))
               )",
        )
        .bind(uid)
        .bind(uid)
        .fetch_one(&self.pool)
        .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let rows: Vec<PgAbProfileRow> = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, COALESCE(u.username, '') AS owner, ab.note,
                    COALESCE(
                        MAX(CASE WHEN r.principal_type = 'user' THEN r.rule END),
                        MAX(CASE WHEN r.principal_type = 'user_group' THEN r.rule END),
                        MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END)
                    )::smallint AS rule
             FROM address_books ab
             INNER JOIN address_book_rules r ON r.ab_id = ab.id
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.kind = 'shared'
               AND (
                   r.principal_type = 'everyone'
                   OR (r.principal_type = 'user' AND r.principal_id = $1)
                   OR (r.principal_type = 'user_group' AND r.principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                   ))
               )
             GROUP BY ab.id, ab.name, u.username, ab.note
             ORDER BY ab.name ASC, ab.id ASC
             LIMIT $3 OFFSET $4",
        )
        .bind(uid)
        .bind(uid)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows
                .into_iter()
                .map(|r| AddressBookProfile {
                    guid: r.guid.to_string(),
                    name: r.name,
                    owner: r.owner,
                    note: r.note,
                    rule: i32::from(r.rule),
                })
                .collect(),
        })
    }

    pub async fn authorize_ab_access(&self, user: &User, ab_guid: &str) -> Result<i32, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let uid = parse_uuid(&user.id, "user.id")?;

        let ab: Option<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = $1")
                .bind(ab_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((kind, owner_user_id)) = ab else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };

        if kind == "personal" {
            if owner_user_id == Some(uid) {
                return Ok(3);
            }
            return Err(StoreError::Forbidden(
                "cannot access another user's personal address book".to_owned(),
            ));
        }

        if owner_user_id == Some(uid) || user.is_admin() {
            return Ok(3);
        }

        let rule: Option<(Option<i16>,)> = sqlx::query_as(
            "SELECT COALESCE(
                 MAX(CASE WHEN principal_type = 'user' THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )::smallint
             FROM address_book_rules
             WHERE ab_id = $1
               AND (
                   principal_type = 'everyone'
                   OR (principal_type = 'user' AND principal_id = $2)
                   OR (principal_type = 'user_group' AND principal_id IN (
                       SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $3
                   ))
               )",
        )
        .bind(ab_id)
        .bind(uid)
        .bind(uid)
        .fetch_optional(&self.pool)
        .await?;

        match rule.and_then(|(r,)| r) {
            Some(r) if r >= 1 => Ok(i32::from(r)),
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;

        let pagination = crate::resolve_pagination(current, page_size, 200);

        let (total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM address_book_peers WHERE ab_id = $1")
                .bind(ab_id)
                .fetch_one(&self.pool)
                .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let rows: Vec<PgAbPeerRow> = sqlx::query_as(
            "SELECT p.id, p.peer_id, p.alias,
                    COALESCE(NULLIF(d.os_username, ''), p.username) AS username,
                    COALESCE(NULLIF(d.hostname, ''), p.hostname) AS hostname,
                    COALESCE(NULLIF(d.platform, ''), p.platform) AS platform,
                    p.password_hash, p.password_enc, p.force_always_relay,
                    p.rdp_port, p.rdp_username, p.note,
                    (d.id IS NOT NULL) AS same_server
             FROM address_book_peers p
             LEFT JOIN devices d ON d.peer_id = p.peer_id
             WHERE p.ab_id = $1
             ORDER BY p.created_at ASC, p.peer_id ASC
             LIMIT $2 OFFSET $3",
        )
        .bind(ab_id)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let mut tags_by_peer: HashMap<Uuid, Vec<String>> = HashMap::new();
        if !rows.is_empty() {
            let page_peer_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
            let tag_pairs: Vec<PgPeerTagPairRow> = sqlx::query_as(
                "SELECT pt.ab_peer_id, t.name AS tag_name
                 FROM address_book_peer_tags pt
                 INNER JOIN address_book_tags t ON t.ab_id = pt.ab_id AND t.id = pt.tag_id
                 WHERE pt.ab_id = $1 AND pt.ab_peer_id = ANY($2)
                 ORDER BY t.name ASC",
            )
            .bind(ab_id)
            .bind(&page_peer_ids)
            .fetch_all(&self.pool)
            .await?;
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
            let row_id_str = r.id.to_string();
            let password = match r.password_enc.as_deref() {
                Some(enc) if !enc.is_empty() => {
                    let bytes = self.envelope.decrypt(
                        "address_book_peers",
                        &row_id_str,
                        "password_enc",
                        enc,
                    )?;
                    String::from_utf8(bytes.to_vec()).map_err(|e| {
                        StoreError::Crypto(format!("decrypted AB password is not UTF-8: {e}"))
                    })?
                }
                _ => String::new(),
            };
            let tags = tags_by_peer.remove(&r.id).unwrap_or_default();
            data.push(AddressBookPeer {
                id: row_id_str,
                peer_id: r.peer_id,
                alias: r.alias.unwrap_or_default(),
                username: r.username.unwrap_or_default(),
                hostname: r.hostname.unwrap_or_default(),
                platform: r.platform.unwrap_or_default(),
                hash: r.password_hash.unwrap_or_default(),
                password,
                force_always_relay: r.force_always_relay,
                rdp_port: r.rdp_port.unwrap_or_default(),
                rdp_username: r.rdp_username.unwrap_or_default(),
                note: r.note.unwrap_or_default(),
                tags,
                same_server: r.same_server,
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let peer_id = input.peer_id.trim();
        if peer_id.is_empty() || peer_id.len() > 100 {
            return Err(StoreError::Validation("invalid peer id".to_owned()));
        }

        let row_id = Uuid::now_v7();
        let row_id_str = row_id.to_string();
        let now = OffsetDateTime::now_utc();
        let password_enc = match input.password_plain.as_deref().filter(|s| !s.is_empty()) {
            Some(plain) => Some(self.envelope.encrypt(
                "address_book_peers",
                &row_id_str,
                "password_enc",
                plain.as_bytes(),
            )?),
            None => None,
        };

        let mut tx = self.pool.begin().await?;
        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO address_book_peers (
                id, ab_id, peer_id, alias, username, hostname, platform,
                password_hash, password_enc, force_always_relay, rdp_port,
                rdp_username, note, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (ab_id, peer_id) DO NOTHING
             RETURNING id",
        )
        .bind(row_id)
        .bind(ab_id)
        .bind(peer_id)
        .bind(&input.alias)
        .bind(&input.username)
        .bind(&input.hostname)
        .bind(&input.platform)
        .bind(&input.password_hash)
        .bind(&password_enc)
        .bind(input.force_always_relay)
        .bind(&input.rdp_port)
        .bind(&input.rdp_username)
        .bind(&input.note)
        .bind(now)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;

        let target_row_id = match inserted {
            Some((id,)) => id,
            None => {
                let (existing_id,): (Uuid,) = sqlx::query_as(
                    "SELECT id FROM address_book_peers WHERE ab_id = $1 AND peer_id = $2",
                )
                .bind(ab_id)
                .bind(peer_id)
                .fetch_one(&mut *tx)
                .await?;
                existing_id
            }
        };

        if !input.tags.is_empty() {
            set_peer_tags_tx(&mut tx, ab_id, target_row_id, &input.tags, now).await?;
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_book_peers WHERE ab_id = $1 AND peer_id = $2 FOR UPDATE",
        )
        .bind(ab_id)
        .bind(&input.peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((row_id,)) = existing else {
            return Err(StoreError::NotFound(format!(
                "peer {} in address book {ab_guid}",
                input.peer_id
            )));
        };
        let row_id_str = row_id.to_string();

        if let Some(alias) = &input.alias {
            sqlx::query("UPDATE address_book_peers SET alias = $1, updated_at = $2 WHERE id = $3")
                .bind(alias)
                .bind(now)
                .bind(row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(username) = &input.username {
            sqlx::query(
                "UPDATE address_book_peers SET username = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(username)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(hostname) = &input.hostname {
            sqlx::query(
                "UPDATE address_book_peers SET hostname = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(hostname)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(platform) = &input.platform {
            sqlx::query(
                "UPDATE address_book_peers SET platform = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(platform)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(hash) = &input.password_hash {
            sqlx::query(
                "UPDATE address_book_peers SET password_hash = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(hash)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(plain) = &input.password_plain {
            let enc = if plain.is_empty() {
                None
            } else {
                Some(self.envelope.encrypt(
                    "address_book_peers",
                    &row_id_str,
                    "password_enc",
                    plain.as_bytes(),
                )?)
            };
            sqlx::query(
                "UPDATE address_book_peers SET password_enc = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(&enc)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(far) = input.force_always_relay {
            sqlx::query(
                "UPDATE address_book_peers SET force_always_relay = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(far)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(rdp_port) = &input.rdp_port {
            sqlx::query(
                "UPDATE address_book_peers SET rdp_port = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(rdp_port)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(rdp_username) = &input.rdp_username {
            sqlx::query(
                "UPDATE address_book_peers SET rdp_username = $1, updated_at = $2 WHERE id = $3",
            )
            .bind(rdp_username)
            .bind(now)
            .bind(row_id)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(note) = &input.note {
            sqlx::query("UPDATE address_book_peers SET note = $1, updated_at = $2 WHERE id = $3")
                .bind(note)
                .bind(now)
                .bind(row_id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(tags) = &input.tags {
            set_peer_tags_tx(&mut tx, ab_id, row_id, tags, now).await?;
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let mut tx = self.pool.begin().await?;
        for pid in peer_ids {
            sqlx::query("DELETE FROM address_book_peers WHERE ab_id = $1 AND peer_id = $2")
                .bind(ab_id)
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let rows: Vec<PgAbTagRow> = sqlx::query_as(
            "SELECT name, color FROM address_book_tags WHERE ab_id = $1 ORDER BY name ASC",
        )
        .bind(ab_id)
        .fetch_all(&self.pool)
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let tag_id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        sqlx::query(
            "INSERT INTO address_book_tags (id, ab_id, name, color, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (ab_id, name) DO UPDATE SET color = EXCLUDED.color",
        )
        .bind(tag_id)
        .bind(ab_id)
        .bind(name)
        .bind(color)
        .bind(now)
        .execute(&self.pool)
        .await?;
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let new_name = new_name.trim();
        if new_name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let res =
            sqlx::query("UPDATE address_book_tags SET name = $1 WHERE ab_id = $2 AND name = $3")
                .bind(new_name)
                .bind(ab_id)
                .bind(old_name)
                .execute(&self.pool)
                .await;
        match res {
            Ok(_) => Ok(()),
            Err(err) if is_pg_unique_violation(&err) => Err(StoreError::Conflict(format!(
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        sqlx::query("UPDATE address_book_tags SET color = $1 WHERE ab_id = $2 AND name = $3")
            .bind(color)
            .bind(ab_id)
            .bind(name)
            .execute(&self.pool)
            .await?;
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
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let mut tx = self.pool.begin().await?;
        for name in names {
            sqlx::query("DELETE FROM address_book_tags WHERE ab_id = $1 AND name = $2")
                .bind(ab_id)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

async fn set_peer_tags_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ab_id: Uuid,
    ab_peer_id: Uuid,
    tags: &[String],
    now: OffsetDateTime,
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM address_book_peer_tags WHERE ab_id = $1 AND ab_peer_id = $2")
        .bind(ab_id)
        .bind(ab_peer_id)
        .execute(&mut **tx)
        .await?;

    // N10: Canonicalize (trim, sort, dedup) tag names before inserting so concurrent saves
    // sharing multiple new tags in opposite input orders always acquire unique-index locks
    // in identical lexicographical order and never deadlock (40P01).
    let mut normalized_tags: Vec<&str> = tags
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    normalized_tags.sort_unstable();
    normalized_tags.dedup();

    for tag_name in normalized_tags {
        // N10: Use ON CONFLICT DO NOTHING + SELECT so concurrent peer saves sharing a brand-new
        // tag within the same address book never abort on unique constraint violation.
        let new_tag_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO address_book_tags (id, ab_id, name, color, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (ab_id, name) DO NOTHING",
        )
        .bind(new_tag_id)
        .bind(ab_id)
        .bind(tag_name)
        .bind(DEFAULT_TAG_COLOR)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        let (tag_id,): (Uuid,) =
            sqlx::query_as("SELECT id FROM address_book_tags WHERE ab_id = $1 AND name = $2")
                .bind(ab_id)
                .bind(tag_name)
                .fetch_one(&mut **tx)
                .await?;

        sqlx::query(
            "INSERT INTO address_book_peer_tags (ab_id, ab_peer_id, tag_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (ab_peer_id, tag_id) DO NOTHING",
        )
        .bind(ab_id)
        .bind(ab_peer_id)
        .bind(tag_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
