use crate::error::StoreError;
use crate::models::{
    DeviceGroupAclRecord, DeviceGroupRecord, SecurityAuditInput, UserGroupMemberRecord,
    UserGroupRecord,
};
use crate::postgres::{
    PgStore, bump_device_identity_version_tx, is_pg_unique_violation, parse_uuid,
};
use cinder_core::{DeviceAclPermission, normalize_identifier};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
struct PgUserGroupRow {
    id: Uuid,
    name: String,
    note: Option<String>,
    member_count: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgUserGroupRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            note: row.try_get("note")?,
            member_count: row.try_get("member_count")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl From<PgUserGroupRow> for UserGroupRecord {
    fn from(r: PgUserGroupRow) -> Self {
        Self {
            id: r.id.to_string(),
            name: r.name,
            note: r.note,
            member_count: r.member_count.max(0) as u64,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug)]
struct PgUserGroupMemberRow {
    user_id: Uuid,
    username: String,
    display_name: Option<String>,
    role: String,
    is_active: bool,
}

impl<'r> FromRow<'r, PgRow> for PgUserGroupMemberRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            user_id: row.try_get("user_id")?,
            username: row.try_get("username")?,
            display_name: row.try_get("display_name")?,
            role: row.try_get("role")?,
            is_active: row.try_get("is_active")?,
        })
    }
}

#[derive(Debug)]
struct PgDeviceGroupRow {
    id: Uuid,
    name: String,
    note: Option<String>,
    device_count: i64,
    acl_count: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgDeviceGroupRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            note: row.try_get("note")?,
            device_count: row.try_get("device_count")?,
            acl_count: row.try_get("acl_count")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl From<PgDeviceGroupRow> for DeviceGroupRecord {
    fn from(r: PgDeviceGroupRow) -> Self {
        Self {
            id: r.id.to_string(),
            name: r.name,
            note: r.note,
            device_count: r.device_count.max(0) as u64,
            acl_count: r.acl_count.max(0) as u64,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug)]
struct PgDeviceGroupAclRow {
    id: Uuid,
    device_group_id: Uuid,
    principal_type: String,
    principal_id: Uuid,
    principal_name: Option<String>,
    permission: String,
}

impl<'r> FromRow<'r, PgRow> for PgDeviceGroupAclRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            device_group_id: row.try_get("device_group_id")?,
            principal_type: row.try_get("principal_type")?,
            principal_id: row.try_get("principal_id")?,
            principal_name: row.try_get("principal_name")?,
            permission: row.try_get("permission")?,
        })
    }
}

fn validate_group_name(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 100 {
        return Err(StoreError::Validation(
            "group name must be 1..=100 characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

impl PgStore {
    // -----------------------------------------------------------------------
    // User Groups & Members (7-level acyclic lock order: L2 -> L3 -> L4 -> L5)
    // -----------------------------------------------------------------------

    pub async fn list_user_groups(&self) -> Result<Vec<UserGroupRecord>, StoreError> {
        let rows: Vec<PgUserGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM user_group_members m WHERE m.user_group_id = g.id) AS member_count,
                    g.created_at, g.updated_at
             FROM user_groups g
             ORDER BY g.name ASC, g.id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Locks `(actor_uid, target_uid)` in strict `L2 users (id ASC) FOR KEY SHARE` order,
    /// verifies the live actor guard, and returns the target user's `username` if found (A01).
    async fn lock_actor_and_keyshare_user_pg_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
        target_uid: Uuid,
    ) -> Result<Option<String>, StoreError> {
        let Some(guard) = actor_guard else {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT username FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
            return Ok(row.map(|(u,)| u));
        };
        let Ok(actor_uid) = Uuid::parse_str(guard.user_id.trim()) else {
            return Err(StoreError::Forbidden("account no longer exists".to_owned()));
        };
        Self::lock_actor_pre_l2_pg_tx(tx, guard, None).await?;
        if actor_uid == target_uid {
            Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await?;
            let row: Option<(String,)> =
                sqlx::query_as("SELECT username FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
            return Ok(row.map(|(u,)| u));
        }
        if actor_uid < target_uid {
            Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await?;
            let row: Option<(String,)> =
                sqlx::query_as("SELECT username FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
            Ok(row.map(|(u,)| u))
        } else {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT username FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(target_uid)
                    .fetch_optional(&mut **tx)
                    .await?;
            Self::verify_actor_guard_l2_and_leaf_pg_tx(tx, guard).await?;
            Ok(row.map(|(u,)| u))
        }
    }

    pub async fn create_user_group(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        self.create_user_group_guarded(name, note, audit, None)
            .await
    }

    pub async fn create_user_group_guarded(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        let clean_name = validate_group_name(name)?;
        let norm = normalize_identifier(&clean_name);
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = Uuid::now_v7();
        let id_str = id.to_string();
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO user_groups (id, name, name_norm, note, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(&clean_name)
        .bind(&norm)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "user group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(UserGroupRecord {
            id: id_str,
            name: clean_name,
            note: clean_note,
            member_count: 0,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_user_group(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        self.update_user_group_guarded(group_id, name, note, audit, None)
            .await
    }

    pub async fn update_user_group_guarded(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let cur: Option<PgUserGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM user_group_members m WHERE m.user_group_id = g.id) AS member_count,
                    g.created_at, g.updated_at
             FROM user_groups g WHERE g.id = $1 FOR UPDATE OF g",
        )
        .bind(gid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cur) = cur else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        };

        let next_name = match name {
            Some(n) => validate_group_name(n)?,
            None => cur.name,
        };
        let next_norm = normalize_identifier(&next_name);
        let next_note = match note {
            Some(opt) => opt
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.note,
        };

        let res = sqlx::query(
            "UPDATE user_groups SET name = $1, name_norm = $2, note = $3, updated_at = $4 WHERE id = $5",
        )
        .bind(&next_name)
        .bind(&next_norm)
        .bind(&next_note)
        .bind(now)
        .bind(gid)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "user group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(UserGroupRecord {
            id: cur.id.to_string(),
            name: next_name,
            note: next_note,
            member_count: cur.member_count.max(0) as u64,
            created_at: cur.created_at,
            updated_at: now,
        })
    }

    /// Strict 7-level lock order: `L2 actor -> L3 user_groups -> L4 address_books (id ASC) -> L5 device_groups (id ASC)`.
    pub async fn delete_user_group(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.delete_user_group_guarded(group_id, audit, None).await
    }

    pub async fn delete_user_group_guarded(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }

        // L3: lock user_group FOR UPDATE
        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM user_groups WHERE id = $1 FOR UPDATE")
                .bind(gid)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        // L4: lock associated address_books in id ASC order
        let _locked_abs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_books
             WHERE id IN (
                 SELECT ab_id FROM address_book_rules
                 WHERE principal_type = 'user_group' AND principal_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(gid)
        .fetch_all(&mut *tx)
        .await?;

        // L5: lock associated device_groups in id ASC order
        let _locked_dgs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM device_groups
             WHERE id IN (
                 SELECT device_group_id FROM device_group_acls
                 WHERE principal_type = 'user_group' AND principal_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(gid)
        .fetch_all(&mut *tx)
        .await?;

        sqlx::query(
            "DELETE FROM address_book_rules WHERE principal_type = 'user_group' AND principal_id = $1",
        )
        .bind(gid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM device_group_acls WHERE principal_type = 'user_group' AND principal_id = $1",
        )
        .bind(gid)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM user_groups WHERE id = $1")
            .bind(gid)
            .execute(&mut *tx)
            .await?;

        bump_device_identity_version_tx(&mut tx, now).await?;
        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_user_group_members(
        &self,
        group_id: &str,
    ) -> Result<Vec<UserGroupMemberRecord>, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        };
        let exists: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM user_groups WHERE id = $1")
            .bind(gid)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }

        let rows: Vec<PgUserGroupMemberRow> = sqlx::query_as(
            "SELECT u.id AS user_id, u.username, u.display_name, u.role, u.is_active
             FROM user_group_members m
             INNER JOIN users u ON u.id = m.user_id
             WHERE m.user_group_id = $1
             ORDER BY u.username ASC, u.id ASC",
        )
        .bind(gid)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| UserGroupMemberRecord {
                user_id: r.user_id.to_string(),
                username: r.username,
                display_name: r.display_name,
                role: r.role,
                is_active: r.is_active,
            })
            .collect())
    }

    /// Strict 7-level lock order: `L2 users (id ASC FOR KEY SHARE) -> L3 user_groups (FOR UPDATE)`.
    pub async fn add_user_group_member(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.add_user_group_member_guarded(group_id, user_id, audit, None)
            .await
    }

    pub async fn add_user_group_member_guarded(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        };
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // L2 (actor + target in id ASC order) -> L3
        let user_exists = Self::lock_actor_and_keyshare_user_pg_tx(&mut tx, actor_guard, uid)
            .await?
            .is_some();
        if !user_exists {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        }
        let grp_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM user_groups WHERE id = $1 FOR UPDATE")
                .bind(gid)
                .fetch_optional(&mut *tx)
                .await?;
        if grp_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }

        let res = sqlx::query(
            "INSERT INTO user_group_members (user_group_id, user_id)
             VALUES ($1, $2)
             ON CONFLICT (user_group_id, user_id) DO NOTHING",
        )
        .bind(gid)
        .bind(uid)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() > 0 {
            bump_device_identity_version_tx(&mut tx, now).await?;
            if let Some(audit_input) = audit {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Strict 7-level lock order: `L2 users (id ASC) -> L3 user_groups -> L4 address_books (id ASC) -> L5 device_groups (id ASC)`.
    pub async fn remove_user_group_member(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.remove_user_group_member_guarded(group_id, user_id, audit, None)
            .await
    }

    pub async fn remove_user_group_member_guarded(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        };
        let Ok(uid) = Uuid::parse_str(user_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("user {user_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;

        // L2: lock actor + target user in id ASC order FOR KEY SHARE
        let _u = Self::lock_actor_and_keyshare_user_pg_tx(&mut tx, actor_guard, uid).await?;
        // L3: lock user_group FOR UPDATE
        let grp_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM user_groups WHERE id = $1 FOR UPDATE")
                .bind(gid)
                .fetch_optional(&mut *tx)
                .await?;
        if grp_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }
        // L4: lock associated address_books so in-flight content writes serialize cleanly
        let _locked_abs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM address_books
             WHERE id IN (
                 SELECT ab_id FROM address_book_rules
                 WHERE principal_type = 'user_group' AND principal_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(gid)
        .fetch_all(&mut *tx)
        .await?;
        // L5: lock associated device_groups so in-flight device writes serialize cleanly
        let _locked_dgs: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM device_groups
             WHERE id IN (
                 SELECT device_group_id FROM device_group_acls
                 WHERE principal_type = 'user_group' AND principal_id = $1
             )
             ORDER BY id ASC
             FOR UPDATE",
        )
        .bind(gid)
        .fetch_all(&mut *tx)
        .await?;

        let res =
            sqlx::query("DELETE FROM user_group_members WHERE user_group_id = $1 AND user_id = $2")
                .bind(gid)
                .bind(uid)
                .execute(&mut *tx)
                .await?;

        if res.rows_affected() > 0 {
            bump_device_identity_version_tx(&mut tx, now).await?;
            if let Some(audit_input) = audit {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    // -----------------------------------------------------------------------
    // Device Groups & Device Group ACLs (L2/L3 -> L5)
    // -----------------------------------------------------------------------

    pub async fn list_device_groups(&self) -> Result<Vec<DeviceGroupRecord>, StoreError> {
        let rows: Vec<PgDeviceGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM devices d WHERE d.device_group_id = g.id) AS device_count,
                    (SELECT COUNT(*) FROM device_group_acls a WHERE a.device_group_id = g.id) AS acl_count,
                    g.created_at, g.updated_at
             FROM device_groups g
             ORDER BY g.name ASC, g.id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn create_device_group(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        self.create_device_group_guarded(name, note, audit, None)
            .await
    }

    pub async fn create_device_group_guarded(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        let clean_name = validate_group_name(name)?;
        let norm = normalize_identifier(&clean_name);
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = Uuid::now_v7();
        let id_str = id.to_string();
        let now = OffsetDateTime::now_utc();

        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO device_groups (id, name, name_norm, note, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(&clean_name)
        .bind(&norm)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "device group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(DeviceGroupRecord {
            id: id_str,
            name: clean_name,
            note: clean_note,
            device_count: 0,
            acl_count: 0,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_device_group(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        self.update_device_group_guarded(group_id, name, note, audit, None)
            .await
    }

    pub async fn update_device_group_guarded(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let cur: Option<PgDeviceGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM devices d WHERE d.device_group_id = g.id) AS device_count,
                    (SELECT COUNT(*) FROM device_group_acls a WHERE a.device_group_id = g.id) AS acl_count,
                    g.created_at, g.updated_at
             FROM device_groups g WHERE g.id = $1 FOR UPDATE OF g",
        )
        .bind(gid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cur) = cur else {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        };

        let next_name = match name {
            Some(n) => validate_group_name(n)?,
            None => cur.name,
        };
        let next_norm = normalize_identifier(&next_name);
        let next_note = match note {
            Some(opt) => opt
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            None => cur.note,
        };

        let res = sqlx::query(
            "UPDATE device_groups SET name = $1, name_norm = $2, note = $3, updated_at = $4 WHERE id = $5",
        )
        .bind(&next_name)
        .bind(&next_norm)
        .bind(&next_note)
        .bind(now)
        .bind(gid)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_pg_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "device group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(DeviceGroupRecord {
            id: cur.id.to_string(),
            name: next_name,
            note: next_note,
            device_count: cur.device_count.max(0) as u64,
            acl_count: cur.acl_count.max(0) as u64,
            created_at: cur.created_at,
            updated_at: now,
        })
    }

    /// Strict 7-level lock order: `L2 actor -> L5 device_groups FOR UPDATE` (FK `ON DELETE SET NULL` flows forward to L6).
    pub async fn delete_device_group(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.delete_device_group_guarded(group_id, audit, None)
            .await
    }

    pub async fn delete_device_group_guarded(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM device_groups WHERE id = $1 FOR UPDATE")
                .bind(gid)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query("DELETE FROM device_groups WHERE id = $1")
            .bind(gid)
            .execute(&mut *tx)
            .await?;

        bump_device_identity_version_tx(&mut tx, now).await?;
        if let Some(audit_input) = audit {
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_device_group_acls(
        &self,
        group_id: &str,
    ) -> Result<Vec<DeviceGroupAclRecord>, StoreError> {
        let Ok(gid) = Uuid::parse_str(group_id.trim()) else {
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        };
        let exists: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM device_groups WHERE id = $1")
            .bind(gid)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        }

        let rows: Vec<PgDeviceGroupAclRow> = sqlx::query_as(
            "SELECT a.id, a.device_group_id, a.principal_type, a.principal_id,
                    CASE a.principal_type
                        WHEN 'user' THEN (SELECT u.username FROM users u WHERE u.id = a.principal_id)
                        WHEN 'user_group' THEN (SELECT ug.name FROM user_groups ug WHERE ug.id = a.principal_id)
                        ELSE NULL
                    END AS principal_name,
                    a.permission
             FROM device_group_acls a
             WHERE a.device_group_id = $1
             ORDER BY a.principal_type ASC, principal_name ASC, a.id ASC",
        )
        .bind(gid)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| DeviceGroupAclRecord {
                id: r.id.to_string(),
                device_group_id: r.device_group_id.to_string(),
                principal_type: r.principal_type,
                principal_id: r.principal_id.to_string(),
                principal_name: r.principal_name,
                permission: r.permission,
            })
            .collect())
    }

    /// Strict 7-level lock order: `L2 users (id ASC FOR KEY SHARE) -> L3 user_groups (FOR KEY SHARE) -> L5 device_groups (FOR UPDATE)`.
    pub async fn upsert_device_group_acl(
        &self,
        group_id: &str,
        principal_type: &str,
        principal_id: &str,
        permission: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupAclRecord, StoreError> {
        self.upsert_device_group_acl_guarded(
            group_id,
            principal_type,
            principal_id,
            permission,
            audit,
            None,
        )
        .await
    }

    pub async fn upsert_device_group_acl_guarded(
        &self,
        group_id: &str,
        principal_type: &str,
        principal_id: &str,
        permission: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupAclRecord, StoreError> {
        if !matches!(principal_type, "user" | "user_group") {
            return Err(StoreError::Validation(format!(
                "invalid principal_type '{principal_type}' (expected user|user_group)"
            )));
        }
        let parsed_perm = DeviceAclPermission::parse(permission).ok_or_else(|| {
            StoreError::Validation(format!(
                "invalid permission '{permission}' (expected ro|rw|full)"
            ))
        })?;
        let Ok(dgid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        };
        let Ok(pid) = Uuid::parse_str(principal_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Err(StoreError::NotFound(format!(
                "{principal_type} {principal_id}"
            )));
        };
        let now = OffsetDateTime::now_utc();
        let new_id = Uuid::now_v7();

        let mut tx = self.pool.begin().await?;
        // L2 (actor + optional target user in id ASC order) -> L3 -> L5
        let principal_name: Option<String> = match principal_type {
            "user" => {
                let uname =
                    Self::lock_actor_and_keyshare_user_pg_tx(&mut tx, actor_guard, pid).await?;
                let Some(uname) = uname else {
                    tx.rollback().await?;
                    return Err(StoreError::NotFound(format!("user {principal_id}")));
                };
                Some(uname)
            }
            "user_group" => {
                if let Some(guard) = actor_guard {
                    Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                }
                let row: Option<(String,)> =
                    sqlx::query_as("SELECT name FROM user_groups WHERE id = $1 FOR KEY SHARE")
                        .bind(pid)
                        .fetch_optional(&mut *tx)
                        .await?;
                let Some((gname,)) = row else {
                    tx.rollback().await?;
                    return Err(StoreError::NotFound(format!("user group {principal_id}")));
                };
                Some(gname)
            }
            _ => unreachable!(),
        };

        // L5: lock device_group FOR UPDATE
        let dg_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM device_groups WHERE id = $1 FOR UPDATE")
                .bind(dgid)
                .fetch_optional(&mut *tx)
                .await?;
        if dg_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        }

        let (acl_uuid,): (Uuid,) = sqlx::query_as(
            "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (device_group_id, principal_type, principal_id) DO UPDATE SET
                 permission = EXCLUDED.permission
             RETURNING id",
        )
        .bind(new_id)
        .bind(dgid)
        .bind(principal_type)
        .bind(pid)
        .bind(parsed_perm.as_str())
        .fetch_one(&mut *tx)
        .await?;

        bump_device_identity_version_tx(&mut tx, now).await?;
        let acl_id_str = acl_uuid.to_string();
        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&acl_id_str);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(DeviceGroupAclRecord {
            id: acl_id_str,
            device_group_id: dgid.to_string(),
            principal_type: principal_type.to_owned(),
            principal_id: pid.to_string(),
            principal_name,
            permission: parsed_perm.as_str().to_owned(),
        })
    }

    pub async fn delete_device_group_acl(
        &self,
        group_id: &str,
        acl_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        self.delete_device_group_acl_guarded(group_id, acl_id, audit, None)
            .await
    }

    pub async fn delete_device_group_acl_guarded(
        &self,
        group_id: &str,
        acl_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let Ok(dgid) = Uuid::parse_str(group_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok(false);
        };
        let Ok(aid) = Uuid::parse_str(acl_id.trim()) else {
            if let Some(guard) = actor_guard {
                let mut tx = self.pool.begin().await?;
                Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
                tx.rollback().await?;
            }
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_pg_tx(&mut tx, guard).await?;
        }
        // L5: lock device_group FOR UPDATE
        let _dg: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM device_groups WHERE id = $1 FOR UPDATE")
                .bind(dgid)
                .fetch_optional(&mut *tx)
                .await?;
        let res =
            sqlx::query("DELETE FROM device_group_acls WHERE id = $1 AND device_group_id = $2")
                .bind(aid)
                .bind(dgid)
                .execute(&mut *tx)
                .await?;
        if res.rows_affected() > 0 {
            bump_device_identity_version_tx(&mut tx, now).await?;
            if let Some(audit_input) = audit {
                Self::insert_security_audit_tx(&mut tx, audit_input).await?;
            }
        }
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    pub(crate) async fn effective_device_permission_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: Uuid,
        owner_user_id: Option<Uuid>,
        device_group_id: Option<Uuid>,
    ) -> Result<DeviceAclPermission, StoreError> {
        let owner_level: i64 = if owner_user_id == Some(user_id) { 2 } else { 0 };
        let acl_level: i64 = if let Some(dg_id) = device_group_id {
            let (lvl,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(
                     MAX(CASE WHEN a.principal_type = 'user' AND a.principal_id = $1 THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     MAX(CASE WHEN a.principal_type = 'user_group' AND a.principal_id IN (
                         SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                     ) THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     0
                 )::BIGINT
                 FROM device_group_acls a
                 WHERE a.device_group_id = $2",
            )
            .bind(user_id)
            .bind(dg_id)
            .fetch_one(&mut **tx)
            .await?;
            lvl
        } else {
            0
        };
        Ok(DeviceAclPermission::from_level(owner_level.max(acl_level)))
    }

    pub async fn get_effective_device_permission(
        &self,
        user_id: &str,
        owner_user_id: Option<&str>,
        device_group_id: Option<&str>,
    ) -> Result<DeviceAclPermission, StoreError> {
        let uid = parse_uuid(user_id, "user_id")?;
        let owner_uid = owner_user_id.and_then(|s| Uuid::parse_str(s.trim()).ok());
        let dg_uid = device_group_id.and_then(|s| Uuid::parse_str(s.trim()).ok());
        let owner_level: i64 = if owner_uid == Some(uid) { 2 } else { 0 };
        let acl_level: i64 = if let Some(dg_id) = dg_uid {
            let (lvl,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(
                     MAX(CASE WHEN a.principal_type = 'user' AND a.principal_id = $1 THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     MAX(CASE WHEN a.principal_type = 'user_group' AND a.principal_id IN (
                         SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $1
                     ) THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     0
                 )::BIGINT
                 FROM device_group_acls a
                 WHERE a.device_group_id = $2",
            )
            .bind(uid)
            .bind(dg_id)
            .fetch_one(&self.pool)
            .await?;
            lvl
        } else {
            0
        };
        Ok(DeviceAclPermission::from_level(owner_level.max(acl_level)))
    }
}
