use crate::error::StoreError;
use crate::models::{
    ActorAuthGuard, DeviceGroupAclRecord, DeviceGroupRecord, SecurityAuditInput,
    UserGroupMemberRecord, UserGroupRecord,
};
use crate::sqlite::{
    SqliteStore, bump_device_identity_version_tx, is_unique_violation, now_ms, try_ms_to_dt,
};
use cinder_core::{DeviceAclPermission, normalize_identifier};
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use uuid::Uuid;

#[derive(Debug)]
struct UserGroupRow {
    id: String,
    name: String,
    note: Option<String>,
    member_count: i64,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for UserGroupRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl TryFrom<UserGroupRow> for UserGroupRecord {
    type Error = StoreError;
    fn try_from(r: UserGroupRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            name: r.name,
            note: r.note,
            member_count: r.member_count.max(0) as u64,
            created_at: try_ms_to_dt(r.created_at, "user_groups.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "user_groups.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct UserGroupMemberRow {
    user_id: String,
    username: String,
    display_name: Option<String>,
    role: String,
    is_active: i64,
}

impl<'r> FromRow<'r, SqliteRow> for UserGroupMemberRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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
struct DeviceGroupRow {
    id: String,
    name: String,
    note: Option<String>,
    device_count: i64,
    acl_count: i64,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for DeviceGroupRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl TryFrom<DeviceGroupRow> for DeviceGroupRecord {
    type Error = StoreError;
    fn try_from(r: DeviceGroupRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id,
            name: r.name,
            note: r.note,
            device_count: r.device_count.max(0) as u64,
            acl_count: r.acl_count.max(0) as u64,
            created_at: try_ms_to_dt(r.created_at, "device_groups.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "device_groups.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct DeviceGroupAclRow {
    id: String,
    device_group_id: String,
    principal_type: String,
    principal_id: String,
    principal_name: Option<String>,
    permission: String,
}

impl<'r> FromRow<'r, SqliteRow> for DeviceGroupAclRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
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

impl SqliteStore {
    // -----------------------------------------------------------------------
    // User Groups & Members
    // -----------------------------------------------------------------------

    pub async fn list_user_groups(&self) -> Result<Vec<UserGroupRecord>, StoreError> {
        let rows: Vec<UserGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM user_group_members m WHERE m.user_group_id = g.id) AS member_count,
                    g.created_at, g.updated_at
             FROM user_groups g
             ORDER BY g.name ASC, g.id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        let clean_name = validate_group_name(name)?;
        let norm = normalize_identifier(&clean_name);
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = Uuid::now_v7().to_string();
        let now = now_ms();

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO user_groups (id, name, name_norm, note, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&clean_name)
        .bind(&norm)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "user group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(UserGroupRecord {
            id,
            name: clean_name,
            note: clean_note,
            member_count: 0,
            created_at: try_ms_to_dt(now, "user_groups.created_at")?,
            updated_at: try_ms_to_dt(now, "user_groups.updated_at")?,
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let cur: Option<UserGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM user_group_members m WHERE m.user_group_id = g.id) AS member_count,
                    g.created_at, g.updated_at
             FROM user_groups g WHERE g.id = ?",
        )
        .bind(group_id)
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
            "UPDATE user_groups SET name = ?, name_norm = ?, note = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&next_name)
        .bind(&next_norm)
        .bind(&next_note)
        .bind(now)
        .bind(group_id)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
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
            id: cur.id,
            name: next_name,
            note: next_note,
            member_count: cur.member_count.max(0) as u64,
            created_at: try_ms_to_dt(cur.created_at, "user_groups.created_at")?,
            updated_at: try_ms_to_dt(now, "user_groups.updated_at")?,
        })
    }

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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM user_groups WHERE id = ?")
            .bind(group_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        // Clean up polymorphic references atomically before deleting user_group.
        sqlx::query(
            "DELETE FROM address_book_rules WHERE principal_type = 'user_group' AND principal_id = ?",
        )
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM device_group_acls WHERE principal_type = 'user_group' AND principal_id = ?",
        )
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM user_groups WHERE id = ?")
            .bind(group_id)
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
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM user_groups WHERE id = ?")
            .bind(group_id)
            .fetch_optional(&self.read_pool)
            .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }

        let rows: Vec<UserGroupMemberRow> = sqlx::query_as(
            "SELECT u.id AS user_id, u.username, u.display_name, u.role, u.is_active
             FROM user_group_members m
             INNER JOIN users u ON u.id = m.user_id
             WHERE m.user_group_id = ?
             ORDER BY u.username ASC, u.id ASC",
        )
        .bind(group_id)
        .fetch_all(&self.read_pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| UserGroupMemberRecord {
                user_id: r.user_id,
                username: r.username,
                display_name: r.display_name,
                role: r.role,
                is_active: r.is_active != 0,
            })
            .collect())
    }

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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let user_exists: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        if user_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user {user_id}")));
        }
        let grp_exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM user_groups WHERE id = ?")
                .bind(group_id)
                .fetch_optional(&mut *tx)
                .await?;
        if grp_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }

        let res = sqlx::query(
            "INSERT OR IGNORE INTO user_group_members (user_group_id, user_id) VALUES (?, ?)",
        )
        .bind(group_id)
        .bind(user_id)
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let grp_exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM user_groups WHERE id = ?")
                .bind(group_id)
                .fetch_optional(&mut *tx)
                .await?;
        if grp_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("user group {group_id}")));
        }

        let res =
            sqlx::query("DELETE FROM user_group_members WHERE user_group_id = ? AND user_id = ?")
                .bind(group_id)
                .bind(user_id)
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
    // Device Groups & Device Group ACLs
    // -----------------------------------------------------------------------

    pub async fn list_device_groups(&self) -> Result<Vec<DeviceGroupRecord>, StoreError> {
        let rows: Vec<DeviceGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM devices d WHERE d.device_group_id = g.id) AS device_count,
                    (SELECT COUNT(*) FROM device_group_acls a WHERE a.device_group_id = g.id) AS acl_count,
                    g.created_at, g.updated_at
             FROM device_groups g
             ORDER BY g.name ASC, g.id ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        let clean_name = validate_group_name(name)?;
        let norm = normalize_identifier(&clean_name);
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = Uuid::now_v7().to_string();
        let now = now_ms();

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query(
            "INSERT INTO device_groups (id, name, name_norm, note, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&clean_name)
        .bind(&norm)
        .bind(&clean_note)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
                return Err(StoreError::Conflict(
                    "device group name already exists".to_owned(),
                ));
            }
            return Err(StoreError::Sqlx(err));
        }

        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&id);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(DeviceGroupRecord {
            id,
            name: clean_name,
            note: clean_note,
            device_count: 0,
            acl_count: 0,
            created_at: try_ms_to_dt(now, "device_groups.created_at")?,
            updated_at: try_ms_to_dt(now, "device_groups.updated_at")?,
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let cur: Option<DeviceGroupRow> = sqlx::query_as(
            "SELECT g.id, g.name, g.note,
                    (SELECT COUNT(*) FROM devices d WHERE d.device_group_id = g.id) AS device_count,
                    (SELECT COUNT(*) FROM device_group_acls a WHERE a.device_group_id = g.id) AS acl_count,
                    g.created_at, g.updated_at
             FROM device_groups g WHERE g.id = ?",
        )
        .bind(group_id)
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
            "UPDATE device_groups SET name = ?, name_norm = ?, note = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&next_name)
        .bind(&next_norm)
        .bind(&next_note)
        .bind(now)
        .bind(group_id)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            tx.rollback().await?;
            if is_unique_violation(&err) {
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
            id: cur.id,
            name: next_name,
            note: next_note,
            device_count: cur.device_count.max(0) as u64,
            acl_count: cur.acl_count.max(0) as u64,
            created_at: try_ms_to_dt(cur.created_at, "device_groups.created_at")?,
            updated_at: try_ms_to_dt(now, "device_groups.updated_at")?,
        })
    }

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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query("DELETE FROM device_groups WHERE id = ?")
            .bind(group_id)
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

    pub async fn list_device_group_acls(
        &self,
        group_id: &str,
    ) -> Result<Vec<DeviceGroupAclRecord>, StoreError> {
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM device_groups WHERE id = ?")
            .bind(group_id)
            .fetch_optional(&self.read_pool)
            .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        }

        let rows: Vec<DeviceGroupAclRow> = sqlx::query_as(
            "SELECT a.id, a.device_group_id, a.principal_type, a.principal_id,
                    CASE a.principal_type
                        WHEN 'user' THEN (SELECT u.username FROM users u WHERE u.id = a.principal_id)
                        WHEN 'user_group' THEN (SELECT ug.name FROM user_groups ug WHERE ug.id = a.principal_id)
                        ELSE NULL
                    END AS principal_name,
                    a.permission
             FROM device_group_acls a
             WHERE a.device_group_id = ?
             ORDER BY a.principal_type ASC, principal_name ASC, a.id ASC",
        )
        .bind(group_id)
        .fetch_all(&self.read_pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| DeviceGroupAclRecord {
                id: r.id,
                device_group_id: r.device_group_id,
                principal_type: r.principal_type,
                principal_id: r.principal_id,
                principal_name: r.principal_name,
                permission: r.permission,
            })
            .collect())
    }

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
        actor_guard: Option<ActorAuthGuard<'_>>,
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
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();

        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        // Verify principal still exists inside write tx
        let principal_name: Option<String> = match principal_type {
            "user" => {
                let row: Option<(String,)> =
                    sqlx::query_as("SELECT username FROM users WHERE id = ?")
                        .bind(principal_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                let Some((uname,)) = row else {
                    tx.rollback().await?;
                    return Err(StoreError::NotFound(format!("user {principal_id}")));
                };
                Some(uname)
            }
            "user_group" => {
                let row: Option<(String,)> =
                    sqlx::query_as("SELECT name FROM user_groups WHERE id = ?")
                        .bind(principal_id)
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

        let dg_exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM device_groups WHERE id = ?")
                .bind(group_id)
                .fetch_optional(&mut *tx)
                .await?;
        if dg_exists.is_none() {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("device group {group_id}")));
        }

        let (acl_id,): (String,) = sqlx::query_as(
            "INSERT INTO device_group_acls (id, device_group_id, principal_type, principal_id, permission)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (device_group_id, principal_type, principal_id) DO UPDATE SET
                 permission = excluded.permission
             RETURNING id",
        )
        .bind(&new_id)
        .bind(group_id)
        .bind(principal_type)
        .bind(principal_id)
        .bind(parsed_perm.as_str())
        .fetch_one(&mut *tx)
        .await?;

        bump_device_identity_version_tx(&mut tx, now).await?;
        if let Some(mut audit_input) = audit {
            if audit_input.target_id.is_none() {
                audit_input.target_id = Some(&acl_id);
            }
            Self::insert_security_audit_tx(&mut tx, audit_input).await?;
        }
        tx.commit().await?;

        Ok(DeviceGroupAclRecord {
            id: acl_id,
            device_group_id: group_id.to_owned(),
            principal_type: principal_type.to_owned(),
            principal_id: principal_id.to_owned(),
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
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        if let Some(guard) = actor_guard {
            Self::verify_actor_guard_tx(&mut tx, guard).await?;
        }
        let res = sqlx::query("DELETE FROM device_group_acls WHERE id = ? AND device_group_id = ?")
            .bind(acl_id)
            .bind(group_id)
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

    /// Computes a regular user's effective device permission using explicit numeric ACL levels
    /// (`ro=1 < rw=2 < full=3`):
    /// - Priority: `user` direct ACL > `user_group` (same-layer MAX)
    /// - Owner defaults to `rw (2)`
    /// - Final = `MAX(owner_default, acl_level)`
    pub(crate) async fn effective_device_permission_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        user_id: &str,
        owner_user_id: Option<&str>,
        device_group_id: Option<&str>,
    ) -> Result<DeviceAclPermission, StoreError> {
        let owner_level: i64 = if owner_user_id == Some(user_id) { 2 } else { 0 };
        let acl_level: i64 = if let Some(dg_id) = device_group_id {
            let (lvl,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(
                     MAX(CASE WHEN a.principal_type = 'user' AND a.principal_id = ? THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     MAX(CASE WHEN a.principal_type = 'user_group' AND a.principal_id IN (
                         SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                     ) THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     0
                 )
                 FROM device_group_acls a
                 WHERE a.device_group_id = ?",
            )
            .bind(user_id)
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
        let owner_level: i64 = if owner_user_id == Some(user_id) { 2 } else { 0 };
        let acl_level: i64 = if let Some(dg_id) = device_group_id {
            let (lvl,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(
                     MAX(CASE WHEN a.principal_type = 'user' AND a.principal_id = ? THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     MAX(CASE WHEN a.principal_type = 'user_group' AND a.principal_id IN (
                         SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                     ) THEN
                         CASE a.permission WHEN 'ro' THEN 1 WHEN 'rw' THEN 2 WHEN 'full' THEN 3 ELSE 0 END
                     END),
                     0
                 )
                 FROM device_group_acls a
                 WHERE a.device_group_id = ?",
            )
            .bind(user_id)
            .bind(user_id)
            .bind(dg_id)
            .fetch_one(&self.read_pool)
            .await?;
            lvl
        } else {
            0
        };
        Ok(DeviceAclPermission::from_level(owner_level.max(acl_level)))
    }
}
