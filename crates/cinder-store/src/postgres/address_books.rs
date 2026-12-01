use crate::error::StoreError;
use crate::models::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, Page, SecurityAuditInput,
    SharedAbRuleRecord, SharedAbSummary, UpdateAbPeerInput, User,
};
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use cinder_core::disambiguate_shared_ab_names;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use std::collections::{BTreeSet, HashMap};
use time::OffsetDateTime;
use uuid::Uuid;

const DEFAULT_TAG_COLOR: i64 = 4_280_391_411;

fn validate_ab_name(name: &str) -> Result<String, StoreError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(StoreError::Validation(
            "address book name must be 1..=128 characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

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
struct PgSharedAbSummaryRow {
    guid: Uuid,
    name: String,
    owner_user_id: Option<Uuid>,
    owner_username: Option<String>,
    note: Option<String>,
    rule: i16,
    peer_count: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgSharedAbSummaryRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            guid: row.try_get("guid")?,
            name: row.try_get("name")?,
            owner_user_id: row.try_get("owner_user_id")?,
            owner_username: row.try_get("owner_username")?,
            note: row.try_get("note")?,
            rule: row.try_get("rule")?,
            peer_count: row.try_get("peer_count")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl PgSharedAbSummaryRow {
    fn into_summary(self, user: &User) -> SharedAbSummary {
        self.into_summary_with_admin(user, user.is_admin())
    }

    fn into_summary_with_admin(self, user: &User, live_is_admin: bool) -> SharedAbSummary {
        let owner_str = self.owner_user_id.map(|u| u.to_string());
        let is_owner = owner_str.as_deref() == Some(user.id.as_str());
        SharedAbSummary {
            guid: self.guid.to_string(),
            name: self.name,
            owner_user_id: owner_str,
            owner_username: self.owner_username,
            note: self.note,
            rule: i32::from(self.rule),
            is_owner,
            can_manage_rules: is_owner || live_is_admin,
            peer_count: self.peer_count.max(0) as u64,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug)]
struct PgSharedAbRuleRow {
    id: Uuid,
    ab_id: Uuid,
    principal_type: String,
    principal_id: Option<Uuid>,
    principal_name: Option<String>,
    rule: i16,
}

impl<'r> FromRow<'r, PgRow> for PgSharedAbRuleRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            ab_id: row.try_get("ab_id")?,
            principal_type: row.try_get("principal_type")?,
            principal_id: row.try_get("principal_id")?,
            principal_name: row.try_get("principal_name")?,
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
        self.get_or_create_personal_ab_with_guard(user, None).await
    }

    pub async fn get_or_create_personal_ab_guarded(
        &self,
        user: &User,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        self.get_or_create_personal_ab_with_guard(
            user,
            actor_guard.map(crate::models::WriteAuthGuard::Admin),
        )
        .await
    }

    pub async fn get_or_create_personal_ab_with_guard(
        &self,
        user: &User,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        if guard.is_none() {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = $1",
            )
            .bind(uid)
            .fetch_optional(&self.pool)
            .await?;
            if let Some((guid,)) = existing {
                return Ok(guid.to_string());
            }
        }

        let guid = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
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
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((created_guid,)) = inserted {
            tx.commit().await?;
            return Ok(created_guid.to_string());
        }

        let (existing_guid,): (Uuid,) = sqlx::query_as(
            "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = $1",
        )
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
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
        let is_admin = user.is_admin();

        let all_rows: Vec<PgAbProfileRow> = sqlx::query_as(
            "SELECT guid, name, owner, note, rule FROM (
                 SELECT ab.id AS guid, ab.name, COALESCE(u.username, '') AS owner, ab.note,
                        (CASE
                            WHEN ab.owner_user_id = $1 OR $2 THEN 3
                            ELSE COALESCE(
                                MAX(CASE WHEN r.principal_type = 'user' AND r.principal_id = $1 THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'user_group' AND r.principal_id IN (
                                    SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                                ) THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END),
                                0
                            )
                        END)::smallint AS rule
                 FROM address_books ab
                 LEFT JOIN address_book_rules r ON r.ab_id = ab.id
                 LEFT JOIN users u ON u.id = ab.owner_user_id
                 WHERE ab.kind = 'shared'
                 GROUP BY ab.id, ab.name, ab.owner_user_id, u.username, ab.note
             ) t
             WHERE t.rule >= 1
             ORDER BY t.name ASC, t.guid::text ASC",
        )
        .bind(uid)
        .bind(is_admin)
        .fetch_all(&self.pool)
        .await?;

        let total = all_rows.len() as u64;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total,
                data: Vec::new(),
            });
        };

        let raw_pairs: Vec<(String, String)> = all_rows
            .iter()
            .map(|r| (r.guid.to_string(), r.name.clone()))
            .collect();
        let disambiguated: HashMap<String, String> = disambiguate_shared_ab_names(&raw_pairs)
            .into_iter()
            .collect();

        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(pagination.limit).unwrap_or(0);
        let data = all_rows
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|r| {
                let guid_str = r.guid.to_string();
                let display_name = disambiguated.get(&guid_str).cloned().unwrap_or(r.name);
                AddressBookProfile {
                    guid: guid_str,
                    name: display_name,
                    owner: r.owner,
                    note: r.note,
                    rule: i32::from(r.rule),
                }
            })
            .collect();

        Ok(Page { total, data })
    }

    /// Locks `L2 users (id = uid) FOR KEY SHARE`, verifies live `(is_active, token_version)`
    /// against the caller's session, and returns whether the live DB role is `admin` (F06).
    async fn verify_live_ab_actor_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        uid: Uuid,
        expected_token_version: i64,
    ) -> Result<bool, StoreError> {
        let row: Option<(bool, String, i64)> = sqlx::query_as(
            "SELECT is_active, role, token_version FROM users WHERE id = $1 FOR KEY SHARE",
        )
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((is_active, role, token_version)) = row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if !is_active || token_version != expected_token_version {
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        Ok(role == "admin")
    }

    /// Locks `L2 users (FOR KEY SHARE) -> L4 address_books (id = ab_id) FOR UPDATE` inside an
    /// active transaction and evaluates `user`'s authoritative effective permission (`1=ro, 2=rw, 3=full`).
    /// Serializes cleanly with `remove_user_group_member` (`L2->L3->L4->L5`),
    /// `delete_user_group` (`L3->L4->L5`), `delete_user_admin` (`L0->L2->L4->L5`), and
    /// `upsert_shared_ab_rule` (`L2->L3->L4`).
    pub(crate) async fn authorize_ab_access_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user: &User,
        ab_id: Uuid,
    ) -> Result<(String, Option<Uuid>, i32, bool), StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        let live_is_admin = Self::verify_live_ab_actor_tx(tx, uid, user.token_version).await?;
        let ab: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT kind, owner_user_id FROM address_books WHERE id = $1 FOR UPDATE",
        )
        .bind(ab_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((kind, owner_user_id)) = ab else {
            return Err(StoreError::NotFound(format!("address book {ab_id}")));
        };

        if kind == "personal" {
            if owner_user_id == Some(uid) {
                return Ok((kind, owner_user_id, 3, live_is_admin));
            }
            return Err(StoreError::Forbidden(
                "cannot access another user's personal address book".to_owned(),
            ));
        }

        if owner_user_id == Some(uid) || live_is_admin {
            return Ok((kind, owner_user_id, 3, live_is_admin));
        }

        let rule: Option<(Option<i16>,)> = sqlx::query_as(
            "SELECT COALESCE(
                 MAX(CASE WHEN principal_type = 'user' AND principal_id = $2 THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' AND principal_id IN (
                     SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                 ) THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )::smallint
             FROM address_book_rules
             WHERE ab_id = $1",
        )
        .bind(ab_id)
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;

        match rule.and_then(|(r,)| r) {
            Some(r) if r >= 1 => Ok((kind, owner_user_id, i32::from(r), live_is_admin)),
            _ => Err(StoreError::Forbidden(
                "no permission to access address book".to_owned(),
            )),
        }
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
                 MAX(CASE WHEN principal_type = 'user' AND principal_id = $2 THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' AND principal_id IN (
                     SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                 ) THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )::smallint
             FROM address_book_rules
             WHERE ab_id = $1",
        )
        .bind(ab_id)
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

    // -----------------------------------------------------------------------
    // Shared Address Book Admin CRUD & Rules (P2-4)
    // -----------------------------------------------------------------------

    pub async fn list_shared_abs_admin(
        &self,
        user: &User,
    ) -> Result<Vec<SharedAbSummary>, StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        let is_admin = user.is_admin();

        let rows: Vec<PgSharedAbSummaryRow> = sqlx::query_as(
            "SELECT guid, name, owner_user_id, owner_username, note, rule, peer_count, created_at, updated_at
             FROM (
                 SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                        ab.note,
                        (CASE
                            WHEN ab.owner_user_id = $1 OR $2 THEN 3
                            ELSE COALESCE(
                                MAX(CASE WHEN r.principal_type = 'user' AND r.principal_id = $1 THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'user_group' AND r.principal_id IN (
                                    SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                                ) THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END),
                                0
                            )
                        END)::smallint AS rule,
                        (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                        ab.created_at, ab.updated_at
                 FROM address_books ab
                 LEFT JOIN address_book_rules r ON r.ab_id = ab.id
                 LEFT JOIN users u ON u.id = ab.owner_user_id
                 WHERE ab.kind = 'shared'
                 GROUP BY ab.id, ab.name, ab.owner_user_id, u.username, ab.note, ab.created_at, ab.updated_at
             ) t
             WHERE t.rule >= 1
             ORDER BY t.name ASC, t.guid::text ASC",
        )
        .bind(uid)
        .bind(is_admin)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|r| r.into_summary(user)).collect())
    }

    pub async fn get_shared_ab_summary(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<SharedAbSummary, StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        let ab_id = parse_uuid(ab_guid, "ab_guid")?;
        let row: Option<PgSharedAbSummaryRow> = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                    ab.note, $1::smallint AS rule,
                    (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                    ab.created_at, ab.updated_at
             FROM address_books ab
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.id = $2 AND ab.kind = 'shared'",
        )
        .bind(perm as i16)
        .bind(ab_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        Ok(r.into_summary(user))
    }

    pub async fn create_shared_ab(
        &self,
        user: &User,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        self.create_shared_ab_guarded(user, name, note, audit, None)
            .await
    }

    pub async fn create_shared_ab_guarded(
        &self,
        user: &User,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        let uid = parse_uuid(&user.id, "user.id")?;
        let clean_name = validate_ab_name(name)?;
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let guid = Uuid::now_v7();
        let guid_str = guid.to_string();
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        // L0.5 -> L1 -> L2 -> L4 lock order (F06 + P1-13)
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let _live_is_admin =
            Self::verify_live_ab_actor_tx(&mut tx, uid, user.token_version).await?;
        sqlx::query(
            "INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at)
             VALUES ($1, 'shared', $2, $3, $4, $5, $6)",
        )
        .bind(guid)
        .bind(uid)
        .bind(&clean_name)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&guid_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(SharedAbSummary {
            guid: guid_str,
            name: clean_name,
            owner_user_id: Some(user.id.clone()),
            owner_username: Some(user.username.clone()),
            note: clean_note,
            rule: 3,
            is_owner: true,
            can_manage_rules: true,
            peer_count: 0,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_shared_ab_meta(
        &self,
        user: &User,
        ab_guid: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        self.update_shared_ab_meta_guarded(user, ab_guid, name, note, audit, None)
            .await
    }

    pub async fn update_shared_ab_meta_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let (kind, _owner, perm, live_is_admin) =
            Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if kind != "shared" {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        }
        if perm < 3 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "full permission required to update shared address book metadata".to_owned(),
            ));
        }

        let cur: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT name, note FROM address_books WHERE id = $1")
                .bind(ab_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((cur_name, cur_note)) = cur else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };

        let next_name = match name {
            Some(n) => validate_ab_name(n)?,
            None => cur_name,
        };
        let next_note = match note {
            Some(opt) => opt
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur_note,
        };

        sqlx::query("UPDATE address_books SET name = $1, note = $2, updated_at = $3 WHERE id = $4")
            .bind(&next_name)
            .bind(&next_note)
            .bind(now)
            .bind(ab_id)
            .execute(&mut *tx)
            .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated: PgSharedAbSummaryRow = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                    ab.note, $1::smallint AS rule,
                    (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                    ab.created_at, ab.updated_at
             FROM address_books ab
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.id = $2",
        )
        .bind(perm as i16)
        .bind(ab_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(updated.into_summary_with_admin(user, live_is_admin))
    }

    /// Deletes a shared address book. Strictly restricted to `owner` or `admin` ONLY.
    pub async fn delete_shared_ab(
        &self,
        user: &User,
        ab_guid: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.delete_shared_ab_guarded(user, ab_guid, audit, None)
            .await
    }

    pub async fn delete_shared_ab_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Ok(false);
        };
        let uid = parse_uuid(&user.id, "user.id")?;
        let mut tx = self.pool.begin().await?;
        // L0.5 -> L1 -> L2 -> L4 lock order (P1-13)
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, uid, user.token_version).await?;
        let existing: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT kind, owner_user_id FROM address_books WHERE id = $1 FOR UPDATE",
        )
        .bind(ab_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((kind, owner_user_id)) = existing else {
            tx.rollback().await?;
            return Ok(false);
        };
        if kind != "shared" {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "cannot delete personal address book".to_owned(),
            ));
        }
        if owner_user_id != Some(uid) && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may delete it".to_owned(),
            ));
        }

        sqlx::query("DELETE FROM address_books WHERE id = $1")
            .bind(ab_id)
            .execute(&mut *tx)
            .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_shared_ab_rules(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<Vec<SharedAbRuleRecord>, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        let uid = parse_uuid(&user.id, "user.id")?;
        let existing: Option<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = $1")
                .bind(ab_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((kind, owner_user_id)) = existing else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        if kind != "shared" {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        }
        if owner_user_id != Some(uid) && !user.is_admin() {
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let rows: Vec<PgSharedAbRuleRow> = sqlx::query_as(
            "SELECT r.id, r.ab_id, r.principal_type, r.principal_id,
                    CASE r.principal_type
                        WHEN 'user' THEN (SELECT u.username FROM users u WHERE u.id = r.principal_id)
                        WHEN 'user_group' THEN (SELECT ug.name FROM user_groups ug WHERE ug.id = r.principal_id)
                        ELSE NULL
                    END AS principal_name,
                    r.rule
             FROM address_book_rules r
             WHERE r.ab_id = $1
             ORDER BY r.principal_type ASC, principal_name ASC NULLS LAST, r.id ASC",
        )
        .bind(ab_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| SharedAbRuleRecord {
                id: r.id.to_string(),
                ab_id: r.ab_id.to_string(),
                principal_type: r.principal_type,
                principal_id: r.principal_id.map(|u| u.to_string()),
                principal_name: r.principal_name,
                rule: i32::from(r.rule),
            })
            .collect())
    }

    /// Strict 7-level lock order:
    /// - `user`: `L2 users (FOR KEY SHARE) -> L4 address_books (FOR UPDATE)`
    /// - `user_group`: `L3 user_groups (FOR KEY SHARE) -> L4 address_books (FOR UPDATE)`
    /// - `everyone`: `L4 address_books (FOR UPDATE)`
    pub async fn upsert_shared_ab_rule(
        &self,
        user: &User,
        ab_guid: &str,
        principal_type: &str,
        principal_id: Option<&str>,
        rule: i32,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<SharedAbRuleRecord, StoreError> {
        self.upsert_shared_ab_rule_guarded(
            user,
            ab_guid,
            principal_type,
            principal_id,
            rule,
            audit,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_shared_ab_rule_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        principal_type: &str,
        principal_id: Option<&str>,
        rule: i32,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<SharedAbRuleRecord, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        let uid = parse_uuid(&user.id, "user.id")?;
        if !matches!(principal_type, "user" | "user_group" | "everyone") {
            return Err(StoreError::Validation(format!(
                "invalid principal_type '{principal_type}' (expected user|user_group|everyone)"
            )));
        }
        if !(1..=3).contains(&rule) {
            return Err(StoreError::Validation(format!(
                "invalid rule '{rule}' (expected 1=ro, 2=rw, 3=full)"
            )));
        }
        let clean_pid = principal_id.map(str::trim).filter(|s| !s.is_empty());
        if principal_type == "everyone" && clean_pid.is_some() {
            return Err(StoreError::Validation(
                "principal_id must be omitted when principal_type is 'everyone'".to_owned(),
            ));
        }
        let target_pid: Option<Uuid> = match (principal_type, clean_pid) {
            ("everyone", None) => None,
            ("user", Some(s)) => {
                let Ok(id) = Uuid::parse_str(s) else {
                    return Err(StoreError::NotFound(format!("user {s}")));
                };
                Some(id)
            }
            ("user_group", Some(s)) => {
                let Ok(id) = Uuid::parse_str(s) else {
                    return Err(StoreError::NotFound(format!("user group {s}")));
                };
                Some(id)
            }
            _ => {
                return Err(StoreError::Validation(
                    "principal_id is required for user and user_group rules".to_owned(),
                ));
            }
        };

        let mut tx = self.pool.begin().await?;

        // L0.5 -> L1 before L2 users (P1-13: strict 8-level lock order).
        if let Some(guard) = actor_guard {
            Self::lock_actor_pre_l2_pg_tx(&mut tx, guard, None).await?;
        }

        // F06 + strict 8-level lock order: lock L2 users (actor + optional target user in
        // sorted id ASC order) -> L3 user_groups (if user_group) -> L4 address_books (FOR UPDATE).
        let (live_is_admin, principal_name): (bool, Option<String>) =
            match (principal_type, target_pid) {
                ("user", Some(pid)) => {
                    let mut user_ids = BTreeSet::new();
                    user_ids.insert(uid);
                    user_ids.insert(pid);
                    let ids: Vec<Uuid> = user_ids.into_iter().collect();
                    let rows: Vec<(Uuid, String, bool, String, i64)> = sqlx::query_as(
                        "SELECT id, username, is_active, role, token_version
                     FROM users WHERE id = ANY($1) ORDER BY id ASC FOR KEY SHARE",
                    )
                    .bind(&ids)
                    .fetch_all(&mut *tx)
                    .await?;
                    let by_id: HashMap<Uuid, (String, bool, String, i64)> = rows
                        .into_iter()
                        .map(|(id, uname, active, role, tv)| (id, (uname, active, role, tv)))
                        .collect();
                    let Some((_, actor_active, actor_role, actor_tv)) = by_id.get(&uid) else {
                        tx.rollback().await?;
                        return Err(StoreError::Forbidden("account no longer exists".to_owned()));
                    };
                    if !*actor_active || *actor_tv != user.token_version {
                        tx.rollback().await?;
                        return Err(StoreError::Forbidden(
                            "account status or credentials changed; please sign in again"
                                .to_owned(),
                        ));
                    }
                    if let Some(guard) = actor_guard {
                        if *actor_tv != guard.expected_token_version {
                            tx.rollback().await?;
                            return Err(StoreError::Forbidden(
                                "account status or credentials changed; please sign in again"
                                    .to_owned(),
                            ));
                        }
                        if !guard.allowed_roles.contains(&actor_role.as_str()) {
                            tx.rollback().await?;
                            return Err(StoreError::Forbidden(
                                "insufficient permissions".to_owned(),
                            ));
                        }
                        Self::verify_actor_session_leaf_pg_tx(&mut tx, uid, guard).await?;
                    }
                    let Some((uname, _, _, _)) = by_id.get(&pid) else {
                        tx.rollback().await?;
                        return Err(StoreError::NotFound(format!("user {pid}")));
                    };
                    (actor_role == "admin", Some(uname.clone()))
                }
                ("user_group", Some(pid)) => {
                    let is_admin =
                        Self::verify_live_ab_actor_tx(&mut tx, uid, user.token_version).await?;
                    if let Some(guard) = actor_guard {
                        Self::verify_actor_session_leaf_pg_tx(&mut tx, uid, guard).await?;
                    }
                    let row: Option<(String,)> =
                        sqlx::query_as("SELECT name FROM user_groups WHERE id = $1 FOR KEY SHARE")
                            .bind(pid)
                            .fetch_optional(&mut *tx)
                            .await?;
                    let Some((gname,)) = row else {
                        tx.rollback().await?;
                        return Err(StoreError::NotFound(format!("user group {pid}")));
                    };
                    (is_admin, Some(gname))
                }
                ("everyone", None) => {
                    let is_admin =
                        Self::verify_live_ab_actor_tx(&mut tx, uid, user.token_version).await?;
                    if let Some(guard) = actor_guard {
                        Self::verify_actor_session_leaf_pg_tx(&mut tx, uid, guard).await?;
                    }
                    (is_admin, None)
                }
                _ => unreachable!(),
            };

        // L4: lock address_books FOR UPDATE
        let ab_row: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT kind, owner_user_id FROM address_books WHERE id = $1 FOR UPDATE",
        )
        .bind(ab_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((kind, owner_user_id)) = ab_row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        if kind != "shared" {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        }
        if owner_user_id != Some(uid) && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let existing_id: Option<(Uuid,)> = if principal_type == "everyone" {
            sqlx::query_as(
                "SELECT id FROM address_book_rules WHERE ab_id = $1 AND principal_type = 'everyone'",
            )
            .bind(ab_id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id FROM address_book_rules
                 WHERE ab_id = $1 AND principal_type = $2 AND principal_id = $3",
            )
            .bind(ab_id)
            .bind(principal_type)
            .bind(target_pid)
            .fetch_optional(&mut *tx)
            .await?
        };

        let rule_uuid = match existing_id {
            Some((id,)) => {
                sqlx::query("UPDATE address_book_rules SET rule = $1 WHERE id = $2")
                    .bind(rule as i16)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                id
            }
            None => {
                let new_id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(new_id)
                .bind(ab_id)
                .bind(principal_type)
                .bind(target_pid)
                .bind(rule as i16)
                .execute(&mut *tx)
                .await?;
                new_id
            }
        };

        let rule_id_str = rule_uuid.to_string();
        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&rule_id_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(SharedAbRuleRecord {
            id: rule_id_str,
            ab_id: ab_id.to_string(),
            principal_type: principal_type.to_owned(),
            principal_id: target_pid.map(|u| u.to_string()),
            principal_name,
            rule,
        })
    }

    pub async fn delete_shared_ab_rule(
        &self,
        user: &User,
        ab_guid: &str,
        rule_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.delete_shared_ab_rule_guarded(user, ab_guid, rule_id, audit, None)
            .await
    }

    pub async fn delete_shared_ab_rule_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        rule_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        let Ok(rid) = Uuid::parse_str(rule_id.trim()) else {
            return Ok(false);
        };
        let uid = parse_uuid(&user.id, "user.id")?;
        let mut tx = self.pool.begin().await?;
        // L0.5 -> L1 -> L2 -> L4 lock order (P1-13)
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, uid, user.token_version).await?;
        let ab_row: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT kind, owner_user_id FROM address_books WHERE id = $1 FOR UPDATE",
        )
        .bind(ab_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((kind, owner_user_id)) = ab_row else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        if kind != "shared" {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        }
        if owner_user_id != Some(uid) && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let res = sqlx::query("DELETE FROM address_book_rules WHERE id = $1 AND ab_id = $2")
            .bind(rid)
            .bind(ab_id)
            .execute(&mut *tx)
            .await?;

        if res.rows_affected() > 0
            && let Some(audit_input) = audit
        {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    // -----------------------------------------------------------------------
    // Address Book Peers & Tags (with In-Tx L4 Lock & Authorization Recheck)
    // -----------------------------------------------------------------------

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
        self.add_ab_peer_guarded(user, ab_guid, input, None).await
    }

    pub async fn add_ab_peer_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        input: AddAbPeerInput,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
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
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        self.update_ab_peer_guarded(user, ab_guid, input, None)
            .await
    }

    pub async fn update_ab_peer_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        input: UpdateAbPeerInput,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_book_peers WHERE ab_id = $1 AND peer_id = $2 FOR UPDATE",
        )
        .bind(ab_id)
        .bind(&input.peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((row_id,)) = existing else {
            tx.rollback().await?;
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
        self.delete_ab_peers_guarded(user, ab_guid, peer_ids, None)
            .await
    }

    pub async fn delete_ab_peers_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        peer_ids: &[String],
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        self.add_ab_tag_guarded(user, ab_guid, name, color, None)
            .await
    }

    pub async fn add_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let tag_id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        self.rename_ab_tag_guarded(user, ab_guid, old_name, new_name, None)
            .await
    }

    pub async fn rename_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: &str,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let new_name = new_name.trim();
        if new_name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let res =
            sqlx::query("UPDATE address_book_tags SET name = $1 WHERE ab_id = $2 AND name = $3")
                .bind(new_name)
                .bind(ab_id)
                .bind(old_name)
                .execute(&mut *tx)
                .await;
        match res {
            Ok(_) => {
                tx.commit().await?;
                Ok(())
            }
            Err(err) if is_pg_unique_violation(&err) => {
                tx.rollback().await?;
                Err(StoreError::Conflict(format!(
                    "tag '{new_name}' already exists"
                )))
            }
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
        self.update_ab_tag_color_guarded(user, ab_guid, name, color, None)
            .await
    }

    pub async fn update_ab_tag_color_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        sqlx::query("UPDATE address_book_tags SET color = $1 WHERE ab_id = $2 AND name = $3")
            .bind(color)
            .bind(ab_id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically renames and/or updates the color of an existing tag in a personal or shared
    /// address book with L4 lock & in-transaction authorization verification.
    pub async fn update_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: Option<&str>,
        color: Option<i64>,
    ) -> Result<AddressBookTag, StoreError> {
        self.update_ab_tag_guarded(user, ab_guid, old_name, new_name, color, None)
            .await
    }

    pub async fn update_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: Option<&str>,
        color: Option<i64>,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<AddressBookTag, StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let existing: Option<PgAbTagRow> = sqlx::query_as(
            "SELECT name, color FROM address_book_tags WHERE ab_id = $1 AND name = $2",
        )
        .bind(ab_id)
        .bind(old_name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cur) = existing else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("tag '{old_name}'")));
        };

        let next_name = match new_name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() {
                    tx.rollback().await?;
                    return Err(StoreError::Validation(
                        "tag name cannot be empty".to_owned(),
                    ));
                }
                t.to_owned()
            }
            None => cur.name,
        };
        let next_color = color.unwrap_or(cur.color);

        let res = sqlx::query(
            "UPDATE address_book_tags SET name = $1, color = $2 WHERE ab_id = $3 AND name = $4",
        )
        .bind(&next_name)
        .bind(next_color)
        .bind(ab_id)
        .bind(old_name)
        .execute(&mut *tx)
        .await;
        match res {
            Ok(_) => {
                tx.commit().await?;
                Ok(AddressBookTag {
                    name: next_name,
                    color: next_color,
                })
            }
            Err(err) if is_pg_unique_violation(&err) => {
                tx.rollback().await?;
                Err(StoreError::Conflict(format!(
                    "tag '{next_name}' already exists"
                )))
            }
            Err(err) => Err(StoreError::Sqlx(err)),
        }
    }

    pub async fn delete_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
    ) -> Result<(), StoreError> {
        self.delete_ab_tags_guarded(user, ab_guid, names, None)
            .await
    }

    pub async fn delete_ab_tags_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        let Ok(ab_id) = Uuid::parse_str(ab_guid.trim()) else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };
        let mut tx = self.pool.begin().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_pg_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_id).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
