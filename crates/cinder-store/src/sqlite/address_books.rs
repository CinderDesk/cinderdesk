use crate::error::StoreError;
use crate::models::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, Page, SecurityAuditInput,
    SharedAbRuleRecord, SharedAbSummary, UpdateAbPeerInput, User,
};
use crate::sqlite::{SqliteStore, is_unique_violation, now_ms, try_ms_to_dt};
use cinder_core::disambiguate_shared_ab_names;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use std::collections::HashMap;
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
struct SharedAbSummaryRow {
    guid: String,
    name: String,
    owner_user_id: Option<String>,
    owner_username: Option<String>,
    note: Option<String>,
    rule: i64,
    peer_count: i64,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for SharedAbSummaryRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl SharedAbSummaryRow {
    fn into_summary(self, user: &User) -> Result<SharedAbSummary, StoreError> {
        self.into_summary_with_admin(user, user.is_admin())
    }

    fn into_summary_with_admin(
        self,
        user: &User,
        live_is_admin: bool,
    ) -> Result<SharedAbSummary, StoreError> {
        let is_owner = self.owner_user_id.as_deref() == Some(user.id.as_str());
        Ok(SharedAbSummary {
            guid: self.guid,
            name: self.name,
            owner_user_id: self.owner_user_id,
            owner_username: self.owner_username,
            note: self.note,
            rule: self.rule as i32,
            is_owner,
            can_manage_rules: is_owner || live_is_admin,
            peer_count: self.peer_count.max(0) as u64,
            created_at: try_ms_to_dt(self.created_at, "address_books.created_at")?,
            updated_at: try_ms_to_dt(self.updated_at, "address_books.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct SharedAbRuleRow {
    id: String,
    ab_id: String,
    principal_type: String,
    principal_id: Option<String>,
    principal_name: Option<String>,
    rule: i64,
}

impl<'r> FromRow<'r, SqliteRow> for SharedAbRuleRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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
        if guard.is_none() {
            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM address_books WHERE kind = 'personal' AND owner_user_id = ?",
            )
            .bind(&user.id)
            .fetch_optional(&self.read_pool)
            .await?;
            if let Some((guid,)) = existing {
                return Ok(guid);
            }
        }

        let guid = Uuid::now_v7().to_string();
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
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

    /// Lists shared address book profiles visible to `user` for RustDesk clients.
    ///
    /// - Uses `LEFT JOIN address_book_rules` so owners & admins always see their books with
    ///   `rule = 3` even when 0 rules or only a `ro (1)` rule exist.
    /// - Non-owner / non-admin users aggregate ONLY their own matching rules with strict
    ///   `user > user_group (MAX) > everyone` precedence.
    /// - Runs deterministic collision-free name disambiguation across the FULL visible set
    ///   (ordered by `name ASC, guid ASC`) BEFORE applying pagination slicing.
    pub async fn list_shared_ab_profiles(
        &self,
        user: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookProfile>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);
        let is_admin = i64::from(user.is_admin());

        let all_rows: Vec<AbProfileRow> = sqlx::query_as(
            "SELECT guid, name, owner, note, rule FROM (
                 SELECT ab.id AS guid, ab.name, COALESCE(u.username, '') AS owner, ab.note,
                        CASE
                            WHEN ab.owner_user_id = ? OR ? = 1 THEN 3
                            ELSE COALESCE(
                                MAX(CASE WHEN r.principal_type = 'user' AND r.principal_id = ? THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'user_group' AND r.principal_id IN (
                                    SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                                ) THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END),
                                0
                            )
                        END AS rule
                 FROM address_books ab
                 LEFT JOIN address_book_rules r ON r.ab_id = ab.id
                 LEFT JOIN users u ON u.id = ab.owner_user_id
                 WHERE ab.kind = 'shared'
                 GROUP BY ab.id, ab.name, ab.owner_user_id, u.username, ab.note
             ) t
             WHERE t.rule >= 1
             ORDER BY t.name ASC, t.guid ASC",
        )
        .bind(&user.id)
        .bind(is_admin)
        .bind(&user.id)
        .bind(&user.id)
        .fetch_all(&self.read_pool)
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
            .map(|r| (r.guid.clone(), r.name.clone()))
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
                let display_name = disambiguated.get(&r.guid).cloned().unwrap_or(r.name);
                AddressBookProfile {
                    guid: r.guid,
                    name: display_name,
                    owner: r.owner,
                    note: r.note,
                    rule: r.rule as i32,
                }
            })
            .collect();

        Ok(Page { total, data })
    }

    /// Re-verifies the actor's live `(is_active, role, token_version)` inside an active write
    /// transaction (F06) and returns whether the live DB role is `admin`.
    async fn verify_live_ab_actor_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        user: &User,
    ) -> Result<bool, StoreError> {
        let row: Option<(i64, String, i64)> =
            sqlx::query_as("SELECT is_active, role, token_version FROM users WHERE id = ?")
                .bind(&user.id)
                .fetch_optional(&mut **tx)
                .await?;
        let Some((is_active, role, token_version)) = row else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        if is_active == 0 || token_version != user.token_version {
            return Err(StoreError::Forbidden(
                "account status or credentials changed; please sign in again".to_owned(),
            ));
        }
        Ok(role == "admin")
    }

    /// Evaluates `user`'s effective address book permission (`1=ro, 2=rw, 3=full`) inside an
    /// active write transaction (`BEGIN IMMEDIATE`) so content/meta mutations cannot race past
    /// a concurrent role demotion, rule revocation, or group membership removal.
    pub(crate) async fn authorize_ab_access_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        user: &User,
        ab_guid: &str,
    ) -> Result<(String, Option<String>, i32, bool), StoreError> {
        let live_is_admin = Self::verify_live_ab_actor_tx(tx, user).await?;
        let ab: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
                .fetch_optional(&mut **tx)
                .await?;
        let Some((kind, owner_user_id)) = ab else {
            return Err(StoreError::NotFound(format!("address book {ab_guid}")));
        };

        if kind == "personal" {
            if owner_user_id.as_deref() == Some(user.id.as_str()) {
                return Ok((kind, owner_user_id, 3, live_is_admin));
            }
            return Err(StoreError::Forbidden(
                "cannot access another user's personal address book".to_owned(),
            ));
        }

        if owner_user_id.as_deref() == Some(user.id.as_str()) || live_is_admin {
            return Ok((kind, owner_user_id, 3, live_is_admin));
        }

        let rule: Option<(Option<i64>,)> = sqlx::query_as(
            "SELECT COALESCE(
                 MAX(CASE WHEN principal_type = 'user' AND principal_id = ? THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' AND principal_id IN (
                     SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                 ) THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )
             FROM address_book_rules
             WHERE ab_id = ?",
        )
        .bind(&user.id)
        .bind(&user.id)
        .bind(ab_guid)
        .fetch_optional(&mut **tx)
        .await?;

        match rule.and_then(|(r,)| r) {
            Some(r) if r >= 1 => Ok((kind, owner_user_id, r as i32, live_is_admin)),
            _ => Err(StoreError::Forbidden(
                "no permission to access address book".to_owned(),
            )),
        }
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
                 MAX(CASE WHEN principal_type = 'user' AND principal_id = ? THEN rule END),
                 MAX(CASE WHEN principal_type = 'user_group' AND principal_id IN (
                     SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                 ) THEN rule END),
                 MAX(CASE WHEN principal_type = 'everyone' THEN rule END)
             )
             FROM address_book_rules
             WHERE ab_id = ?",
        )
        .bind(&user.id)
        .bind(&user.id)
        .bind(ab_guid)
        .fetch_optional(&self.read_pool)
        .await?;

        match rule.and_then(|(r,)| r) {
            Some(r) if r >= 1 => Ok(r as i32),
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
        let is_admin = i64::from(user.is_admin());
        let rows: Vec<SharedAbSummaryRow> = sqlx::query_as(
            "SELECT guid, name, owner_user_id, owner_username, note, rule, peer_count, created_at, updated_at
             FROM (
                 SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                        ab.note,
                        CASE
                            WHEN ab.owner_user_id = ? OR ? = 1 THEN 3
                            ELSE COALESCE(
                                MAX(CASE WHEN r.principal_type = 'user' AND r.principal_id = ? THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'user_group' AND r.principal_id IN (
                                    SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                                ) THEN r.rule END),
                                MAX(CASE WHEN r.principal_type = 'everyone' THEN r.rule END),
                                0
                            )
                        END AS rule,
                        (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                        ab.created_at, ab.updated_at
                 FROM address_books ab
                 LEFT JOIN address_book_rules r ON r.ab_id = ab.id
                 LEFT JOIN users u ON u.id = ab.owner_user_id
                 WHERE ab.kind = 'shared'
                 GROUP BY ab.id, ab.name, ab.owner_user_id, u.username, ab.note, ab.created_at, ab.updated_at
             ) t
             WHERE t.rule >= 1
             ORDER BY t.name ASC, t.guid ASC",
        )
        .bind(&user.id)
        .bind(is_admin)
        .bind(&user.id)
        .bind(&user.id)
        .fetch_all(&self.read_pool)
        .await?;

        rows.into_iter().map(|r| r.into_summary(user)).collect()
    }

    pub async fn get_shared_ab_summary(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<SharedAbSummary, StoreError> {
        let perm = self.authorize_ab_access(user, ab_guid).await?;
        let row: Option<SharedAbSummaryRow> = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                    ab.note, ? AS rule,
                    (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                    ab.created_at, ab.updated_at
             FROM address_books ab
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.id = ? AND ab.kind = 'shared'",
        )
        .bind(i64::from(perm))
        .bind(ab_guid)
        .fetch_optional(&self.read_pool)
        .await?;
        let Some(r) = row else {
            return Err(StoreError::NotFound(format!(
                "shared address book {ab_guid}"
            )));
        };
        r.into_summary(user)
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
        let clean_name = validate_ab_name(name)?;
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let guid = Uuid::now_v7().to_string();
        let now = now_ms();

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let _live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, user).await?;
        sqlx::query(
            "INSERT INTO address_books (id, kind, owner_user_id, name, note, created_at, updated_at)
             VALUES (?, 'shared', ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(&user.id)
        .bind(&clean_name)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&guid);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(SharedAbSummary {
            guid,
            name: clean_name,
            owner_user_id: Some(user.id.clone()),
            owner_username: Some(user.username.clone()),
            note: clean_note,
            rule: 3,
            is_owner: true,
            can_manage_rules: true,
            peer_count: 0,
            created_at: try_ms_to_dt(now, "address_books.created_at")?,
            updated_at: try_ms_to_dt(now, "address_books.updated_at")?,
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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let (kind, _owner, perm, live_is_admin) =
            Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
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
            sqlx::query_as("SELECT name, note FROM address_books WHERE id = ?")
                .bind(ab_guid)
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

        sqlx::query("UPDATE address_books SET name = ?, note = ?, updated_at = ? WHERE id = ?")
            .bind(&next_name)
            .bind(&next_note)
            .bind(now)
            .bind(ab_guid)
            .execute(&mut *tx)
            .await?;

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }

        let updated: SharedAbSummaryRow = sqlx::query_as(
            "SELECT ab.id AS guid, ab.name, ab.owner_user_id, u.username AS owner_username,
                    ab.note, ? AS rule,
                    (SELECT COUNT(*) FROM address_book_peers p WHERE p.ab_id = ab.id) AS peer_count,
                    ab.created_at, ab.updated_at
             FROM address_books ab
             LEFT JOIN users u ON u.id = ab.owner_user_id
             WHERE ab.id = ?",
        )
        .bind(i64::from(perm))
        .bind(ab_guid)
        .fetch_one(&mut *tx)
        .await?;

        let summary = updated.into_summary_with_admin(user, live_is_admin)?;
        tx.commit().await?;
        Ok(summary)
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
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, user).await?;
        let existing: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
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
        let is_owner = owner_user_id.as_deref() == Some(user.id.as_str());
        if !is_owner && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may delete it".to_owned(),
            ));
        }

        sqlx::query("DELETE FROM address_books WHERE id = ?")
            .bind(ab_guid)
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
        let existing: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
                .fetch_optional(&self.read_pool)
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
        if owner_user_id.as_deref() != Some(user.id.as_str()) && !user.is_admin() {
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let rows: Vec<SharedAbRuleRow> = sqlx::query_as(
            "SELECT r.id, r.ab_id, r.principal_type, r.principal_id,
                    CASE r.principal_type
                        WHEN 'user' THEN (SELECT u.username FROM users u WHERE u.id = r.principal_id)
                        WHEN 'user_group' THEN (SELECT ug.name FROM user_groups ug WHERE ug.id = r.principal_id)
                        ELSE NULL
                    END AS principal_name,
                    r.rule
             FROM address_book_rules r
             WHERE r.ab_id = ?
             ORDER BY r.principal_type ASC, principal_name ASC, r.id ASC",
        )
        .bind(ab_guid)
        .fetch_all(&self.read_pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| SharedAbRuleRecord {
                id: r.id,
                ab_id: r.ab_id,
                principal_type: r.principal_type,
                principal_id: r.principal_id,
                principal_name: r.principal_name,
                rule: r.rule as i32,
            })
            .collect())
    }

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
        if principal_type != "everyone" && clean_pid.is_none() {
            return Err(StoreError::Validation(
                "principal_id is required for user and user_group rules".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, user).await?;

        // Verify principal exists inside write tx
        let principal_name: Option<String> = match (principal_type, clean_pid) {
            ("user", Some(pid)) => {
                let row: Option<(String,)> =
                    sqlx::query_as("SELECT username FROM users WHERE id = ?")
                        .bind(pid)
                        .fetch_optional(&mut *tx)
                        .await?;
                let Some((uname,)) = row else {
                    tx.rollback().await?;
                    return Err(StoreError::NotFound(format!("user {pid}")));
                };
                Some(uname)
            }
            ("user_group", Some(pid)) => {
                let row: Option<(String,)> =
                    sqlx::query_as("SELECT name FROM user_groups WHERE id = ?")
                        .bind(pid)
                        .fetch_optional(&mut *tx)
                        .await?;
                let Some((gname,)) = row else {
                    tx.rollback().await?;
                    return Err(StoreError::NotFound(format!("user group {pid}")));
                };
                Some(gname)
            }
            ("everyone", None) => None,
            _ => unreachable!(),
        };

        let ab_row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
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
        if owner_user_id.as_deref() != Some(user.id.as_str()) && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let existing_id: Option<(String,)> = if principal_type == "everyone" {
            sqlx::query_as(
                "SELECT id FROM address_book_rules WHERE ab_id = ? AND principal_type = 'everyone'",
            )
            .bind(ab_guid)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id FROM address_book_rules
                 WHERE ab_id = ? AND principal_type = ? AND principal_id = ?",
            )
            .bind(ab_guid)
            .bind(principal_type)
            .bind(clean_pid)
            .fetch_optional(&mut *tx)
            .await?
        };

        let rule_id = match existing_id {
            Some((id,)) => {
                sqlx::query("UPDATE address_book_rules SET rule = ? WHERE id = ?")
                    .bind(i64::from(rule))
                    .bind(&id)
                    .execute(&mut *tx)
                    .await?;
                id
            }
            None => {
                let new_id = Uuid::now_v7().to_string();
                sqlx::query(
                    "INSERT INTO address_book_rules (id, ab_id, principal_type, principal_id, rule)
                     VALUES (?, ?, ?, ?, ?)",
                )
                .bind(&new_id)
                .bind(ab_guid)
                .bind(principal_type)
                .bind(clean_pid)
                .bind(i64::from(rule))
                .execute(&mut *tx)
                .await?;
                new_id
            }
        };

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&rule_id);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(SharedAbRuleRecord {
            id: rule_id,
            ab_id: ab_guid.to_owned(),
            principal_type: principal_type.to_owned(),
            principal_id: clean_pid.map(ToOwned::to_owned),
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
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let live_is_admin = Self::verify_live_ab_actor_tx(&mut tx, user).await?;
        let ab_row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT kind, owner_user_id FROM address_books WHERE id = ?")
                .bind(ab_guid)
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
        if owner_user_id.as_deref() != Some(user.id.as_str()) && !live_is_admin {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "only the shared address book owner or an administrator may manage rules"
                    .to_owned(),
            ));
        }

        let res = sqlx::query("DELETE FROM address_book_rules WHERE id = ? AND ab_id = ?")
            .bind(rule_id)
            .bind(ab_guid)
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
    // Address Book Peers & Tags (with In-Tx Authorization Recheck)
    // -----------------------------------------------------------------------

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
        self.add_ab_peer_guarded(user, ab_guid, input, None).await
    }

    pub async fn add_ab_peer_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        input: AddAbPeerInput,
        guard: Option<crate::models::WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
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
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM address_book_peers WHERE ab_id = ? AND peer_id = ?")
                .bind(ab_guid)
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
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        let name = name.trim();
        if name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let tag_id = Uuid::now_v7().to_string();
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
        let new_name = new_name.trim();
        if new_name.is_empty() {
            return Err(StoreError::Validation(
                "tag name cannot be empty".to_owned(),
            ));
        }

        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
            Err(err) if is_unique_violation(&err) => {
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
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        sqlx::query("UPDATE address_book_tags SET color = ? WHERE ab_id = ? AND name = ?")
            .bind(color)
            .bind(ab_guid)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically renames and/or updates the color of an existing tag in a personal or shared
    /// address book with in-transaction authorization verification.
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
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

        let existing: Option<AbTagRow> = sqlx::query_as(
            "SELECT name, color FROM address_book_tags WHERE ab_id = ? AND name = ?",
        )
        .bind(ab_guid)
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
            "UPDATE address_book_tags SET name = ?, color = ? WHERE ab_id = ? AND name = ?",
        )
        .bind(&next_name)
        .bind(next_color)
        .bind(ab_guid)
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
            Err(err) if is_unique_violation(&err) => {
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
        let mut tx = self.begin_write().await?;
        if let Some(g) = guard {
            Self::verify_write_guard_tx(&mut tx, g).await?;
        }
        let (_, _, perm, _) = Self::authorize_ab_access_tx(&mut tx, user, ab_guid).await?;
        if perm < 2 {
            tx.rollback().await?;
            return Err(StoreError::Forbidden(
                "read-only permission on address book".to_owned(),
            ));
        }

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
