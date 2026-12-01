use crate::error::StoreError;
use crate::models::{Device, DeviceGroupItem, ImportHbbsSummary, Page, SysinfoTelemetry, User};
use crate::sqlite::{SqliteStore, dt_to_ms, now_ms, try_ms_to_dt, try_opt_ms_to_dt};
use cinder_core::{DirtyPresence, PeerBinding, PeerRecord, RegisterPkOutcome};
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{FromRow, Row};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug)]
struct PeerCoreRow {
    id: String,
    peer_id: String,
    peer_id_binding_version: i64,
    legacy_guid: Option<Vec<u8>>,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    last_ip: Option<String>,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for PeerCoreRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            peer_id: row.try_get("peer_id")?,
            peer_id_binding_version: row.try_get("peer_id_binding_version")?,
            legacy_guid: row.try_get("legacy_guid")?,
            hw_uuid: row.try_get("hw_uuid")?,
            pk: row.try_get("pk")?,
            last_ip: row.try_get("last_ip")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

#[derive(Debug)]
struct DeviceJoinedRow {
    id: String,
    legacy_guid: Option<Vec<u8>>,
    peer_id: String,
    peer_id_binding_version: i64,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    owner_user_id: Option<String>,
    owner_username: Option<String>,
    device_group_id: Option<String>,
    device_group_name: Option<String>,
    alias: Option<String>,
    hostname: Option<String>,
    os_username: Option<String>,
    platform: Option<String>,
    os: Option<String>,
    cpu: Option<String>,
    memory: Option<String>,
    client_version: Option<String>,
    last_ip: Option<String>,
    http_last_ip: Option<String>,
    mac_address: Option<String>,
    info_json: Option<String>,
    status: String,
    note: Option<String>,
    last_seen_at: Option<i64>,
    http_last_seen_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for DeviceJoinedRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            legacy_guid: row.try_get("legacy_guid")?,
            peer_id: row.try_get("peer_id")?,
            peer_id_binding_version: row.try_get("peer_id_binding_version")?,
            hw_uuid: row.try_get("hw_uuid")?,
            pk: row.try_get("pk")?,
            owner_user_id: row.try_get("owner_user_id")?,
            owner_username: row.try_get("owner_username")?,
            device_group_id: row.try_get("device_group_id")?,
            device_group_name: row.try_get("device_group_name")?,
            alias: row.try_get("alias")?,
            hostname: row.try_get("hostname")?,
            os_username: row.try_get("os_username")?,
            platform: row.try_get("platform")?,
            os: row.try_get("os")?,
            cpu: row.try_get("cpu")?,
            memory: row.try_get("memory")?,
            client_version: row.try_get("client_version")?,
            last_ip: row.try_get("last_ip")?,
            http_last_ip: row.try_get("http_last_ip")?,
            mac_address: row.try_get("mac_address")?,
            info_json: row.try_get("info_json")?,
            status: row.try_get("status")?,
            note: row.try_get("note")?,
            last_seen_at: row.try_get("last_seen_at")?,
            http_last_seen_at: row.try_get("http_last_seen_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl TryFrom<DeviceJoinedRow> for Device {
    type Error = StoreError;

    fn try_from(r: DeviceJoinedRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: r.id,
            legacy_guid: r.legacy_guid,
            peer_id: r.peer_id,
            peer_id_binding_version: r.peer_id_binding_version,
            hw_uuid: r.hw_uuid,
            pk: r.pk,
            owner_user_id: r.owner_user_id,
            owner_username: r.owner_username,
            device_group_id: r.device_group_id,
            device_group_name: r.device_group_name,
            alias: r.alias,
            hostname: r.hostname,
            os_username: r.os_username,
            platform: r.platform,
            os: r.os,
            cpu: r.cpu,
            memory: r.memory,
            client_version: r.client_version,
            last_ip: r.last_ip,
            http_last_ip: r.http_last_ip,
            mac_address: r.mac_address,
            info_json: r
                .info_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok()),
            status: r.status,
            note: r.note,
            last_seen_at: try_opt_ms_to_dt(r.last_seen_at, "devices.last_seen_at")?,
            http_last_seen_at: try_opt_ms_to_dt(r.http_last_seen_at, "devices.http_last_seen_at")?,
            created_at: try_ms_to_dt(r.created_at, "devices.created_at")?,
            updated_at: try_ms_to_dt(r.updated_at, "devices.updated_at")?,
        })
    }
}

#[derive(Debug)]
struct DeviceGroupRow {
    id: String,
    name: String,
}

impl<'r> FromRow<'r, SqliteRow> for DeviceGroupRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
        })
    }
}

#[derive(Debug)]
struct LegacyHbbsPeerRow {
    guid: Vec<u8>,
    id: String,
    uuid: Vec<u8>,
    pk: Vec<u8>,
    info: Option<String>,
    status: Option<i64>,
    note: Option<String>,
}

impl<'r> FromRow<'r, SqliteRow> for LegacyHbbsPeerRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            guid: row.try_get("guid")?,
            id: row.try_get("id")?,
            uuid: row.try_get("uuid")?,
            pk: row.try_get("pk")?,
            info: row.try_get("info")?,
            status: row.try_get("status")?,
            note: row.try_get("note")?,
        })
    }
}

#[derive(Debug, Clone)]
struct ExistingImportRow {
    id: String,
    peer_id: String,
    legacy_guid: Option<Vec<u8>>,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    last_ip: Option<String>,
    info_json: Option<String>,
    note: Option<String>,
}

impl<'r> FromRow<'r, SqliteRow> for ExistingImportRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            peer_id: row.try_get("peer_id")?,
            legacy_guid: row.try_get("legacy_guid")?,
            hw_uuid: row.try_get("hw_uuid")?,
            pk: row.try_get("pk")?,
            last_ip: row.try_get("last_ip")?,
            info_json: row.try_get("info_json")?,
            note: row.try_get("note")?,
        })
    }
}

impl SqliteStore {
    pub async fn get_peer_record(&self, peer_id: &str) -> Result<Option<PeerRecord>, StoreError> {
        let row: Option<PeerCoreRow> = sqlx::query_as(
            "SELECT id, peer_id, peer_id_binding_version, legacy_guid, hw_uuid, pk, last_ip, updated_at
             FROM devices WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&self.read_pool)
        .await?;

        row.map(|r| -> Result<PeerRecord, StoreError> {
            Ok(PeerRecord {
                peer_id: r.peer_id,
                binding: Some(PeerBinding {
                    device_id: r.id,
                    binding_version: r.peer_id_binding_version,
                }),
                hw_uuid: r.hw_uuid.unwrap_or_default(),
                pk: r.pk.unwrap_or_default(),
                last_ip: r.last_ip.unwrap_or_default(),
                updated_at: try_ms_to_dt(r.updated_at, "devices.updated_at")?,
            })
        })
        .transpose()
    }

    pub async fn upsert_peer_record(&self, record: PeerRecord) -> Result<(), StoreError> {
        let now = dt_to_ms(record.updated_at);
        let new_id = Uuid::now_v7().to_string();
        let hw_uuid = if record.hw_uuid.is_empty() {
            None
        } else {
            Some(record.hw_uuid)
        };
        let pk = if record.pk.len() == 32 {
            Some(record.pk)
        } else {
            None
        };
        let last_ip = if record.last_ip.is_empty() {
            None
        } else {
            Some(record.last_ip)
        };

        let mut tx = self.begin_write().await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, pk, last_ip, status, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hw_uuid = COALESCE(excluded.hw_uuid, devices.hw_uuid),
                pk = COALESCE(excluded.pk, devices.pk),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                last_seen_at = MAX(COALESCE(devices.last_seen_at, 0), excluded.last_seen_at),
                updated_at = MAX(devices.updated_at, excluded.updated_at)",
        )
        .bind(&new_id)
        .bind(&record.peer_id)
        .bind(&hw_uuid)
        .bind(&pk)
        .bind(&last_ip)
        .bind(default_status.as_str())
        .bind(now)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Atomically validates `hw_uuid` / `(last_ip, pk)` invariants and binds a signaling peer
    /// inside a single `BEGIN IMMEDIATE` transaction (fixes F03 & F09 TOCTOU races).
    pub async fn register_peer_pk_atomic(
        &self,
        record: PeerRecord,
    ) -> Result<RegisterPkOutcome, StoreError> {
        let (outcome, _) = self.register_peer_pk_atomic_bound(record).await?;
        Ok(outcome)
    }

    pub async fn register_peer_pk_atomic_bound(
        &self,
        record: PeerRecord,
    ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), StoreError> {
        let now = dt_to_ms(record.updated_at);
        let new_id = Uuid::now_v7().to_string();
        let hw_uuid = if record.hw_uuid.is_empty() {
            None
        } else {
            Some(record.hw_uuid.clone())
        };
        let pk = if record.pk.len() == 32 {
            Some(record.pk.clone())
        } else {
            None
        };
        let last_ip = if record.last_ip.is_empty() {
            None
        } else {
            Some(record.last_ip.clone())
        };

        let mut tx = self.begin_write().await?;
        let existing: Option<PeerCoreRow> = sqlx::query_as(
            "SELECT id, peer_id, peer_id_binding_version, legacy_guid, hw_uuid, pk, last_ip, updated_at
             FROM devices WHERE peer_id = ?",
        )
        .bind(&record.peer_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(old) = existing
            && let Some(old_uuid) = old.hw_uuid.as_deref()
            && !old_uuid.is_empty()
        {
            // F03: Only enforce hw_uuid binding for signaling-verified rows (valid 32B pk)
            // or imported hbbs rows (legacy_guid present), never unverified legacy HTTP-only rows.
            let verified_binding =
                old.pk.as_deref().is_some_and(|p| p.len() == 32) || old.legacy_guid.is_some();
            if verified_binding {
                if old_uuid != record.hw_uuid.as_slice() {
                    tx.rollback().await?;
                    return Ok((RegisterPkOutcome::UuidMismatch, None));
                }
                if let Some(old_pk) = old.pk.as_deref()
                    && old_pk.len() == 32
                    && old.last_ip.as_deref() != Some(record.last_ip.as_str())
                    && old_pk != record.pk.as_slice()
                {
                    tx.rollback().await?;
                    return Ok((RegisterPkOutcome::UuidMismatch, None));
                }
            }
        }

        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        let (device_id, binding_version): (String, i64) = sqlx::query_as(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, pk, last_ip, status, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hw_uuid = COALESCE(excluded.hw_uuid, devices.hw_uuid),
                pk = COALESCE(excluded.pk, devices.pk),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                last_seen_at = MAX(COALESCE(devices.last_seen_at, 0), excluded.last_seen_at),
                updated_at = MAX(devices.updated_at, excluded.updated_at)
             RETURNING id, peer_id_binding_version",
        )
        .bind(&new_id)
        .bind(&record.peer_id)
        .bind(&hw_uuid)
        .bind(&pk)
        .bind(&last_ip)
        .bind(default_status.as_str())
        .bind(now)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((
            RegisterPkOutcome::Ok,
            Some(PeerBinding {
                device_id,
                binding_version,
            }),
        ))
    }

    pub async fn get_device_by_peer_id(&self, peer_id: &str) -> Result<Option<Device>, StoreError> {
        let row: Option<DeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&self.read_pool)
        .await?;
        row.map(TryInto::try_into).transpose()
    }

    /// Updates hardware/OS telemetry from unauthenticated `/api/sysinfo`.
    ///
    /// Security invariants (F02, F03):
    /// - NEVER writes or modifies signaling-authoritative `hw_uuid`, `pk`, or `last_ip`.
    /// - NEVER overwrites admin-assigned `owner_user_id`, `device_group_id`, `alias`, `status`, or `note`.
    /// - Records HTTP observation strictly in `http_last_ip` / `http_last_seen_at`.
    pub async fn update_sysinfo_telemetry(&self, t: SysinfoTelemetry) -> Result<(), StoreError> {
        let peer_id = crate::models::validate_peer_id(&t.peer_id)?;
        let info_json = crate::models::encode_audit_json_sqlite(t.info_json.as_deref());
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();

        let mut tx = self.begin_write().await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hostname, os_username, platform, os, cpu, memory,
                client_version, mac_address, http_last_ip, http_last_seen_at, info_json, status, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hostname = COALESCE(excluded.hostname, devices.hostname),
                os_username = COALESCE(excluded.os_username, devices.os_username),
                platform = COALESCE(excluded.platform, devices.platform),
                os = COALESCE(excluded.os, devices.os),
                cpu = COALESCE(excluded.cpu, devices.cpu),
                memory = COALESCE(excluded.memory, devices.memory),
                client_version = COALESCE(excluded.client_version, devices.client_version),
                mac_address = COALESCE(excluded.mac_address, devices.mac_address),
                http_last_ip = COALESCE(excluded.http_last_ip, devices.http_last_ip),
                http_last_seen_at = MAX(COALESCE(devices.http_last_seen_at, 0), excluded.http_last_seen_at),
                info_json = excluded.info_json,
                updated_at = MAX(devices.updated_at, excluded.updated_at)",
        )
        .bind(&new_id)
        .bind(peer_id)
        .bind(&t.hostname)
        .bind(&t.os_username)
        .bind(&t.platform)
        .bind(&t.os)
        .bind(&t.cpu)
        .bind(&t.memory)
        .bind(&t.client_version)
        .bind(&t.mac_address)
        .bind(&t.http_last_ip)
        .bind(now)
        .bind(&info_json)
        .bind(default_status.as_str())
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Updates HTTP telemetry observation from `/api/heartbeat` without touching signaling
    /// identity (`hw_uuid`/`pk`/`last_ip`) or admin metadata (F03).
    pub async fn update_heartbeat_telemetry(
        &self,
        peer_id: &str,
        http_last_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();
        let mut tx = self.begin_write().await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, http_last_ip, http_last_seen_at, status, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                http_last_ip = COALESCE(excluded.http_last_ip, devices.http_last_ip),
                http_last_seen_at = MAX(COALESCE(devices.http_last_seen_at, 0), excluded.http_last_seen_at),
                updated_at = MAX(devices.updated_at, excluded.updated_at)",
        )
        .bind(&new_id)
        .bind(peer_id)
        .bind(http_last_ip)
        .bind(now)
        .bind(default_status.as_str())
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Verified HTTP `/api/sysinfo` update (R2-P1-06): updates ONLY an existing device whose
    /// signaling-registered `hw_uuid` matches `hw_uuid`. Never inserts ghost devices and never
    /// modifies `hw_uuid`, `pk`, `last_ip`, or admin metadata. Returns `Ok(true)` if matched.
    pub async fn update_sysinfo_telemetry_verified(
        &self,
        t: SysinfoTelemetry,
        hw_uuid: &[u8],
    ) -> Result<bool, StoreError> {
        if hw_uuid.is_empty() {
            return Ok(false);
        }
        let peer_id = crate::models::validate_peer_id(&t.peer_id)?;
        let info_json = crate::models::encode_audit_json_sqlite(t.info_json.as_deref());
        let now = now_ms();

        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "UPDATE devices SET
                hostname = COALESCE(?, hostname),
                os_username = COALESCE(?, os_username),
                platform = COALESCE(?, platform),
                os = COALESCE(?, os),
                cpu = COALESCE(?, cpu),
                memory = COALESCE(?, memory),
                client_version = COALESCE(?, client_version),
                mac_address = COALESCE(?, mac_address),
                http_last_ip = COALESCE(?, http_last_ip),
                http_last_seen_at = MAX(COALESCE(http_last_seen_at, 0), ?),
                info_json = ?,
                updated_at = MAX(updated_at, ?)
             WHERE peer_id = ? AND hw_uuid IS NOT NULL AND hw_uuid = ?",
        )
        .bind(&t.hostname)
        .bind(&t.os_username)
        .bind(&t.platform)
        .bind(&t.os)
        .bind(&t.cpu)
        .bind(&t.memory)
        .bind(&t.client_version)
        .bind(&t.mac_address)
        .bind(&t.http_last_ip)
        .bind(now)
        .bind(&info_json)
        .bind(now)
        .bind(peer_id)
        .bind(hw_uuid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Verified HTTP `/api/heartbeat` update (R2-P1-06): updates ONLY an existing device whose
    /// signaling-registered `hw_uuid` matches `hw_uuid`. Returns `Ok(true)` if matched.
    pub async fn update_heartbeat_telemetry_verified(
        &self,
        peer_id: &str,
        hw_uuid: &[u8],
        http_last_ip: Option<&str>,
    ) -> Result<bool, StoreError> {
        if hw_uuid.is_empty() {
            return Ok(false);
        }
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "UPDATE devices SET
                http_last_ip = COALESCE(?, http_last_ip),
                http_last_seen_at = MAX(COALESCE(http_last_seen_at, 0), ?),
                updated_at = MAX(updated_at, ?)
             WHERE peer_id = ? AND hw_uuid IS NOT NULL AND hw_uuid = ?",
        )
        .bind(http_last_ip)
        .bind(now)
        .bind(now)
        .bind(peer_id)
        .bind(hw_uuid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Coalesced batch flush of dirty in-memory `RuntimeHub` signaling presence records
    /// (60s cadence + Phase B shutdown).
    ///
    /// Identity & monotonicity invariants (F11 / R01):
    /// - Strictly requires an immutable `(device_id, peer_id, peer_id_binding_version)` match so
    ///   a delayed flush from a previous holder of a reused `peer_id` can NEVER overwrite a newer
    ///   or renamed device's row even with identical timestamps.
    /// - Never regresses `last_seen_at`, `last_ip`, or `updated_at`.
    pub async fn flush_presence_batch(
        &self,
        updates: &[DirtyPresence],
    ) -> Result<usize, StoreError> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_write().await?;
        let mut count = 0usize;
        for entry in updates {
            let Some(binding) = &entry.binding else {
                continue;
            };
            let ms = dt_to_ms(entry.last_seen_utc);
            let res = sqlx::query(
                "UPDATE devices
                 SET last_ip = ?,
                     last_seen_at = ?,
                     updated_at = MAX(updated_at, ?)
                 WHERE id = ?
                   AND peer_id = ?
                   AND peer_id_binding_version = ?
                   AND (last_seen_at IS NULL OR last_seen_at <= ?)",
            )
            .bind(&entry.last_ip)
            .bind(ms)
            .bind(ms)
            .bind(&binding.device_id)
            .bind(&entry.peer_id)
            .bind(binding.binding_version)
            .bind(ms)
            .execute(&mut *tx)
            .await?;
            count += res.rows_affected() as usize;
        }
        tx.commit().await?;
        Ok(count)
    }

    pub async fn assign_device_admin_metadata(
        &self,
        peer_id: &str,
        owner_user_id: Option<&str>,
        device_group_id: Option<&str>,
        alias: Option<&str>,
        status: &str,
        note: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.begin_write().await?;
        let res = sqlx::query(
            "UPDATE devices
             SET owner_user_id = ?, device_group_id = ?, alias = ?, status = ?, note = ?,
                 updated_at = MAX(updated_at, ?)
             WHERE peer_id = ?",
        )
        .bind(owner_user_id)
        .bind(device_group_id)
        .bind(alias)
        .bind(status)
        .bind(note)
        .bind(now)
        .bind(peer_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Err(StoreError::NotFound(format!("device {peer_id}")));
        }
        crate::sqlite::bump_device_identity_version_tx(&mut tx, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Lists peers accessible to `requester`, honoring optional client `status` filter (F12):
    /// - `Some(1)` -> non-blocked devices (`status != 'blocked'`)
    /// - `Some(0)` -> blocked devices (`status = 'blocked'`)
    /// - `None` -> all accessible devices
    pub async fn list_accessible_peers(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
        status_filter: Option<i32>,
    ) -> Result<Page<Device>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        let status_clause = match status_filter {
            Some(1) => "d.status != 'blocked'",
            Some(0) => "d.status = 'blocked'",
            _ => "1 = 1",
        };

        if requester.is_admin() {
            let count_sql = format!("SELECT COUNT(*) FROM devices d WHERE {status_clause}");
            let (total,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(count_sql))
                .fetch_one(&self.read_pool)
                .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };

            let list_sql = format!(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE {status_clause}
                 ORDER BY d.peer_id ASC
                 LIMIT ? OFFSET ?"
            );
            let rows: Vec<DeviceJoinedRow> = sqlx::query_as(sqlx::AssertSqlSafe(list_sql))
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<Result<Vec<_>, _>>()?,
            })
        } else {
            let count_sql = format!(
                "SELECT COUNT(*) FROM devices d
                 WHERE ({status_clause})
                   AND (
                       d.owner_user_id = ?
                       OR d.device_group_id IN (
                           SELECT a.device_group_id FROM device_group_acls a
                           WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                              OR (a.principal_type = 'user_group' AND a.principal_id IN (
                                  SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                              ))
                       )
                   )"
            );
            let (total,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(count_sql))
                .bind(&requester.id)
                .bind(&requester.id)
                .bind(&requester.id)
                .fetch_one(&self.read_pool)
                .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };

            let list_sql = format!(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE ({status_clause})
                   AND (
                       d.owner_user_id = ?
                       OR d.device_group_id IN (
                           SELECT a.device_group_id FROM device_group_acls a
                           WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                              OR (a.principal_type = 'user_group' AND a.principal_id IN (
                                  SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                              ))
                       )
                   )
                 ORDER BY d.peer_id ASC
                 LIMIT ? OFFSET ?"
            );
            let rows: Vec<DeviceJoinedRow> = sqlx::query_as(sqlx::AssertSqlSafe(list_sql))
                .bind(&requester.id)
                .bind(&requester.id)
                .bind(&requester.id)
                .bind(pagination.limit)
                .bind(offset)
                .fetch_all(&self.read_pool)
                .await?;

            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<Result<Vec<_>, _>>()?,
            })
        }
    }

    pub async fn list_accessible_device_groups(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<DeviceGroupItem>, StoreError> {
        let pagination = crate::resolve_pagination(current, page_size, 200);

        if requester.is_admin() {
            let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM device_groups")
                .fetch_one(&self.read_pool)
                .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };
            let rows: Vec<DeviceGroupRow> = sqlx::query_as(
                "SELECT id, name FROM device_groups ORDER BY name_norm ASC LIMIT ? OFFSET ?",
            )
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.read_pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(|r| DeviceGroupItem {
                        id: r.id,
                        name: r.name,
                    })
                    .collect(),
            })
        } else {
            let (total,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM device_groups
                 WHERE id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                        ))
                 )",
            )
            .bind(&requester.id)
            .bind(&requester.id)
            .fetch_one(&self.read_pool)
            .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };

            let rows: Vec<DeviceGroupRow> = sqlx::query_as(
                "SELECT id, name FROM device_groups
                 WHERE id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                        ))
                 )
                 ORDER BY name_norm ASC
                 LIMIT ? OFFSET ?",
            )
            .bind(&requester.id)
            .bind(&requester.id)
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.read_pool)
            .await?;

            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(|r| DeviceGroupItem {
                        id: r.id,
                        name: r.name,
                    })
                    .collect(),
            })
        }
    }

    /// Idempotently imports peers from an upstream `rustdesk-server` `db_v2.sqlite3` database (F07).
    ///
    /// - Resolves existing devices by BOTH `peer_id` and `legacy_guid` so upstream peer renames
    ///   (same 16-byte `guid`, new public `peer_id`) smoothly update `peer_id` on the existing row
    ///   while preserving internal `devices.id`, `owner_user_id`, `device_group_id`, `alias`, and `status`.
    /// - If `legacy_guid` and `peer_id` match two DIFFERENT existing devices, skips the conflicting row
    ///   and records it in `conflict_peer_ids` without rolling back the rest of the batch.
    /// - Existing non-empty admin `note` values are preserved (only backfilled when NULL/empty).
    pub async fn import_hbbs_sqlite(
        &self,
        source_path: &Path,
        overwrite_pk: bool,
    ) -> Result<ImportHbbsSummary, StoreError> {
        let src_opts = SqliteConnectOptions::new()
            .filename(source_path)
            .read_only(true);
        let src_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(src_opts)
            .await?;

        let rows: Vec<LegacyHbbsPeerRow> =
            sqlx::query_as("SELECT guid, id, uuid, pk, info, status, note FROM peer")
                .fetch_all(&src_pool)
                .await?;
        src_pool.close().await;

        let mut summary = ImportHbbsSummary {
            total_rows: rows.len(),
            ..ImportHbbsSummary::default()
        };
        let now = now_ms();
        let mut tx = self.begin_write().await?;

        for row in rows {
            let legacy_guid = if row.guid.is_empty() {
                None
            } else {
                Some(row.guid)
            };
            let hw_uuid = if row.uuid.is_empty() {
                None
            } else {
                Some(row.uuid)
            };
            let pk = if row.pk.len() == 32 {
                Some(row.pk)
            } else {
                None
            };
            let info_json = row
                .info
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && serde_json::from_str::<Value>(s).is_ok())
                .map(ToOwned::to_owned);
            let last_ip = info_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("ip").and_then(Value::as_str).map(ToOwned::to_owned));
            let note = row
                .note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let status = match row.status {
                Some(0) => "blocked",
                _ => "approved",
            };

            let by_peer_id: Option<ExistingImportRow> = sqlx::query_as(
                "SELECT id, peer_id, legacy_guid, hw_uuid, pk, last_ip, info_json, note
                 FROM devices WHERE peer_id = ?",
            )
            .bind(&row.id)
            .fetch_optional(&mut *tx)
            .await?;

            let by_guid: Option<ExistingImportRow> = if let Some(guid) = &legacy_guid {
                sqlx::query_as(
                    "SELECT id, peer_id, legacy_guid, hw_uuid, pk, last_ip, info_json, note
                     FROM devices WHERE legacy_guid = ?",
                )
                .bind(guid)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                None
            };

            let (existing, is_rename) = match (by_peer_id, by_guid) {
                (None, None) => (None, false),
                (Some(a), Some(b)) if a.id != b.id => {
                    // GUID and peer_id point to two distinct devices — skip without aborting batch.
                    summary.skipped_identity_conflict += 1;
                    summary.conflict_peer_ids.push(row.id);
                    continue;
                }
                (Some(a), None)
                    if a.legacy_guid.is_some()
                        && legacy_guid.is_some()
                        && a.legacy_guid != legacy_guid =>
                {
                    // F07: Existing peer_id already belongs to a different hbbs GUID — never merge two identities.
                    summary.skipped_identity_conflict += 1;
                    summary.conflict_peer_ids.push(row.id);
                    continue;
                }
                (None, Some(b)) => (Some(b), true),
                (Some(a), _) => (Some(a), false),
            };

            match existing {
                None => {
                    let new_id = Uuid::now_v7().to_string();
                    sqlx::query(
                        "INSERT INTO devices (
                            id, legacy_guid, peer_id, hw_uuid, pk, last_ip, info_json,
                            status, note, created_at, updated_at
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&new_id)
                    .bind(&legacy_guid)
                    .bind(&row.id)
                    .bind(&hw_uuid)
                    .bind(&pk)
                    .bind(&last_ip)
                    .bind(&info_json)
                    .bind(status)
                    .bind(&note)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                    summary.inserted += 1;
                }
                Some(ex) => {
                    let pk_differs = match (&ex.pk, &pk) {
                        (Some(a), Some(b)) => a != b,
                        _ => false,
                    };
                    if pk_differs && !overwrite_pk {
                        summary.skipped_pk_conflict += 1;
                        summary.conflict_peer_ids.push(row.id);
                        continue;
                    }

                    // Compute exact effective values so `updated` vs `skipped_unchanged` is accurate.
                    let next_peer_id = if is_rename {
                        row.id.clone()
                    } else {
                        ex.peer_id.clone()
                    };
                    let next_legacy_guid = ex.legacy_guid.clone().or(legacy_guid);
                    let next_hw_uuid = hw_uuid.or_else(|| ex.hw_uuid.clone());
                    let next_pk = if pk_differs {
                        pk
                    } else {
                        pk.or_else(|| ex.pk.clone())
                    };
                    let next_last_ip = last_ip.or_else(|| ex.last_ip.clone());
                    let next_info_json = info_json.or_else(|| ex.info_json.clone());
                    // Preserve non-empty admin-managed notes; only backfill if currently absent.
                    let next_note = ex
                        .note
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(ToOwned::to_owned)
                        .or(note);

                    let changed = next_peer_id != ex.peer_id
                        || next_legacy_guid != ex.legacy_guid
                        || next_hw_uuid != ex.hw_uuid
                        || next_pk != ex.pk
                        || next_last_ip != ex.last_ip
                        || next_info_json != ex.info_json
                        || next_note != ex.note;

                    if !changed {
                        summary.skipped_unchanged += 1;
                        continue;
                    }

                    let binding_bump: i64 = i64::from(is_rename);
                    sqlx::query(
                        "UPDATE devices
                         SET peer_id = ?,
                             peer_id_binding_version = peer_id_binding_version + ?,
                             legacy_guid = ?,
                             hw_uuid = ?,
                             pk = ?,
                             last_ip = ?,
                             info_json = ?,
                             note = ?,
                             updated_at = MAX(updated_at, ?)
                         WHERE id = ?",
                    )
                    .bind(&next_peer_id)
                    .bind(binding_bump)
                    .bind(&next_legacy_guid)
                    .bind(&next_hw_uuid)
                    .bind(&next_pk)
                    .bind(&next_last_ip)
                    .bind(&next_info_json)
                    .bind(&next_note)
                    .bind(now)
                    .bind(&ex.id)
                    .execute(&mut *tx)
                    .await?;

                    if is_rename {
                        crate::sqlite::bump_device_identity_version_tx(&mut tx, now).await?;
                        summary.renamed += 1;
                    } else {
                        summary.updated += 1;
                    }
                }
            }
        }

        tx.commit().await?;
        Ok(summary)
    }
}
