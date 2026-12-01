use crate::error::StoreError;
use crate::models::{Device, DeviceGroupItem, ImportHbbsSummary, Page, SysinfoTelemetry, User};
use crate::postgres::{PgStore, is_pg_unique_violation, parse_uuid};
use cinder_core::{DirtyPresence, PeerBinding, PeerRecord, RegisterPkOutcome};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{FromRow, Row};
use std::path::Path;
use time::OffsetDateTime;
use uuid::Uuid;

async fn lock_peer_id_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    peer_id: &str,
) -> Result<(), StoreError> {
    crate::postgres::pg_xact_lock_tx(tx, crate::postgres::PgXactLockNamespace::PeerId, peer_id)
        .await
}

#[derive(Debug)]
struct PgPeerCoreRow {
    id: Uuid,
    peer_id: String,
    peer_id_binding_version: i64,
    legacy_guid: Option<Vec<u8>>,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    last_ip: Option<String>,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgPeerCoreRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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
pub(crate) struct PgDeviceJoinedRow {
    id: Uuid,
    legacy_guid: Option<Vec<u8>>,
    peer_id: String,
    peer_id_binding_version: i64,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    owner_user_id: Option<Uuid>,
    owner_username: Option<String>,
    device_group_id: Option<Uuid>,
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
    info_json: Option<Value>,
    status: String,
    note: Option<String>,
    last_seen_at: Option<OffsetDateTime>,
    http_last_seen_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl<'r> FromRow<'r, PgRow> for PgDeviceJoinedRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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

impl From<PgDeviceJoinedRow> for Device {
    fn from(r: PgDeviceJoinedRow) -> Self {
        Self {
            id: r.id.to_string(),
            legacy_guid: r.legacy_guid,
            peer_id: r.peer_id,
            peer_id_binding_version: r.peer_id_binding_version,
            hw_uuid: r.hw_uuid,
            pk: r.pk,
            owner_user_id: r.owner_user_id.map(|u| u.to_string()),
            owner_username: r.owner_username,
            device_group_id: r.device_group_id.map(|u| u.to_string()),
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
            info_json: r.info_json,
            status: r.status,
            note: r.note,
            last_seen_at: r.last_seen_at,
            http_last_seen_at: r.http_last_seen_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug)]
struct HbbsPeerRow {
    guid: Option<Vec<u8>>,
    id: String,
    uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    status: Option<i64>,
    note: Option<String>,
    info: Option<String>,
}

impl<'r> FromRow<'r, SqliteRow> for HbbsPeerRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            guid: row.try_get("guid").ok(),
            id: row.try_get("id")?,
            uuid: row.try_get("uuid").ok(),
            pk: row.try_get("pk").ok(),
            status: row.try_get("status").ok(),
            note: row.try_get("note").ok(),
            info: row.try_get("info").ok(),
        })
    }
}

#[derive(Debug)]
struct ExistingImportDevice {
    id: Uuid,
    peer_id: String,
    legacy_guid: Option<Vec<u8>>,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    last_ip: Option<String>,
    info_json: Option<Value>,
    note: Option<String>,
}

impl<'r> FromRow<'r, PgRow> for ExistingImportDevice {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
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

impl PgStore {
    pub async fn get_peer_record(&self, peer_id: &str) -> Result<Option<PeerRecord>, StoreError> {
        let row: Option<PgPeerCoreRow> = sqlx::query_as(
            "SELECT id, peer_id, peer_id_binding_version, legacy_guid, hw_uuid, pk, last_ip, updated_at
             FROM devices WHERE peer_id = $1",
        )
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| PeerRecord {
            peer_id: r.peer_id,
            binding: Some(PeerBinding {
                device_id: r.id.to_string(),
                binding_version: r.peer_id_binding_version,
            }),
            hw_uuid: r.hw_uuid.unwrap_or_default(),
            pk: r.pk.unwrap_or_default(),
            last_ip: r.last_ip.unwrap_or_default(),
            updated_at: r.updated_at,
        }))
    }

    pub async fn upsert_peer_record(&self, record: PeerRecord) -> Result<(), StoreError> {
        let now = record.updated_at;
        let new_id = Uuid::now_v7();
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

        let mut tx = self.pool.begin().await?;
        lock_peer_id_tx(&mut tx, &record.peer_id).await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, pk, last_ip, status, last_seen_at, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (peer_id) DO UPDATE SET
                hw_uuid = COALESCE(EXCLUDED.hw_uuid, devices.hw_uuid),
                pk = COALESCE(EXCLUDED.pk, devices.pk),
                last_ip = COALESCE(EXCLUDED.last_ip, devices.last_ip),
                last_seen_at = GREATEST(COALESCE(devices.last_seen_at, EXCLUDED.last_seen_at), EXCLUDED.last_seen_at),
                updated_at = GREATEST(devices.updated_at, EXCLUDED.updated_at)",
        )
        .bind(new_id)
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
    /// using a per-peer transaction advisory lock (fixes F03, F09 & N03 TOCTOU races on PostgreSQL).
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
        let now = record.updated_at;
        let new_id = Uuid::now_v7();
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

        let mut tx = self.pool.begin().await?;
        // Serialize concurrent first-time registrations and online imports for the exact same peer_id.
        lock_peer_id_tx(&mut tx, &record.peer_id).await?;

        let existing: Option<PgPeerCoreRow> = sqlx::query_as(
            "SELECT id, peer_id, peer_id_binding_version, legacy_guid, hw_uuid, pk, last_ip, updated_at
             FROM devices WHERE peer_id = $1 FOR UPDATE",
        )
        .bind(&record.peer_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(old) = existing
            && let Some(old_uuid) = old.hw_uuid.as_deref()
            && !old_uuid.is_empty()
        {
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
        let (device_id, binding_version): (Uuid, i64) = sqlx::query_as(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, pk, last_ip, status, last_seen_at, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (peer_id) DO UPDATE SET
                hw_uuid = COALESCE(EXCLUDED.hw_uuid, devices.hw_uuid),
                pk = COALESCE(EXCLUDED.pk, devices.pk),
                last_ip = COALESCE(EXCLUDED.last_ip, devices.last_ip),
                last_seen_at = GREATEST(COALESCE(devices.last_seen_at, EXCLUDED.last_seen_at), EXCLUDED.last_seen_at),
                updated_at = GREATEST(devices.updated_at, EXCLUDED.updated_at)
             RETURNING id, peer_id_binding_version",
        )
        .bind(new_id)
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
                device_id: device_id.to_string(),
                binding_version,
            }),
        ))
    }

    pub async fn get_device_by_peer_id(&self, peer_id: &str) -> Result<Option<Device>, StoreError> {
        let row: Option<PgDeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = $1",
        )
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    pub async fn update_sysinfo_telemetry(&self, t: SysinfoTelemetry) -> Result<(), StoreError> {
        let peer_id = crate::models::validate_peer_id(&t.peer_id)?;
        let now = OffsetDateTime::now_utc();
        let new_id = Uuid::now_v7();
        let info_val: Option<Value> =
            crate::models::normalize_audit_json_value(t.info_json.as_deref());

        let mut tx = self.pool.begin().await?;
        lock_peer_id_tx(&mut tx, peer_id).await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hostname, os_username, platform, os, cpu, memory,
                client_version, mac_address, http_last_ip, http_last_seen_at, info_json, status, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
             ON CONFLICT (peer_id) DO UPDATE SET
                hostname = COALESCE(EXCLUDED.hostname, devices.hostname),
                os_username = COALESCE(EXCLUDED.os_username, devices.os_username),
                platform = COALESCE(EXCLUDED.platform, devices.platform),
                os = COALESCE(EXCLUDED.os, devices.os),
                cpu = COALESCE(EXCLUDED.cpu, devices.cpu),
                memory = COALESCE(EXCLUDED.memory, devices.memory),
                client_version = COALESCE(EXCLUDED.client_version, devices.client_version),
                mac_address = COALESCE(EXCLUDED.mac_address, devices.mac_address),
                http_last_ip = COALESCE(EXCLUDED.http_last_ip, devices.http_last_ip),
                http_last_seen_at = GREATEST(COALESCE(devices.http_last_seen_at, EXCLUDED.http_last_seen_at), EXCLUDED.http_last_seen_at),
                info_json = EXCLUDED.info_json,
                updated_at = GREATEST(devices.updated_at, EXCLUDED.updated_at)",
        )
        .bind(new_id)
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
        .bind(&info_val)
        .bind(default_status.as_str())
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_heartbeat_telemetry(
        &self,
        peer_id: &str,
        http_last_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        let peer_id = crate::models::validate_peer_id(peer_id)?;
        let now = OffsetDateTime::now_utc();
        let new_id = Uuid::now_v7();
        let mut tx = self.pool.begin().await?;
        lock_peer_id_tx(&mut tx, peer_id).await?;
        let default_status = Self::get_default_device_status_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, http_last_ip, http_last_seen_at, status, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (peer_id) DO UPDATE SET
                http_last_ip = COALESCE(EXCLUDED.http_last_ip, devices.http_last_ip),
                http_last_seen_at = GREATEST(COALESCE(devices.http_last_seen_at, EXCLUDED.http_last_seen_at), EXCLUDED.http_last_seen_at),
                updated_at = GREATEST(devices.updated_at, EXCLUDED.updated_at)",
        )
        .bind(new_id)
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
    /// signaling-registered `hw_uuid` matches `hw_uuid`. Returns `Ok(true)` if matched.
    pub async fn update_sysinfo_telemetry_verified(
        &self,
        t: SysinfoTelemetry,
        hw_uuid: &[u8],
    ) -> Result<bool, StoreError> {
        if hw_uuid.is_empty() {
            return Ok(false);
        }
        let peer_id = crate::models::validate_peer_id(&t.peer_id)?;
        let now = OffsetDateTime::now_utc();
        let info_val: Option<Value> =
            crate::models::normalize_audit_json_value(t.info_json.as_deref());

        let mut tx = self.pool.begin().await?;
        lock_peer_id_tx(&mut tx, peer_id).await?;
        let res = sqlx::query(
            "UPDATE devices SET
                hostname = COALESCE($1, hostname),
                os_username = COALESCE($2, os_username),
                platform = COALESCE($3, platform),
                os = COALESCE($4, os),
                cpu = COALESCE($5, cpu),
                memory = COALESCE($6, memory),
                client_version = COALESCE($7, client_version),
                mac_address = COALESCE($8, mac_address),
                http_last_ip = COALESCE($9, http_last_ip),
                http_last_seen_at = GREATEST(COALESCE(http_last_seen_at, $10), $10),
                info_json = $11,
                updated_at = GREATEST(updated_at, $10)
             WHERE peer_id = $12 AND hw_uuid IS NOT NULL AND hw_uuid = $13",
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
        .bind(&info_val)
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
        let now = OffsetDateTime::now_utc();
        let mut tx = self.pool.begin().await?;
        lock_peer_id_tx(&mut tx, peer_id).await?;
        let res = sqlx::query(
            "UPDATE devices SET
                http_last_ip = COALESCE($1, http_last_ip),
                http_last_seen_at = GREATEST(COALESCE(http_last_seen_at, $2), $2),
                updated_at = GREATEST(updated_at, $2)
             WHERE peer_id = $3 AND hw_uuid IS NOT NULL AND hw_uuid = $4",
        )
        .bind(http_last_ip)
        .bind(now)
        .bind(peer_id)
        .bind(hw_uuid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn flush_presence_batch(
        &self,
        updates: &[DirtyPresence],
    ) -> Result<usize, StoreError> {
        const BATCH_CHUNK: usize = 500;
        if updates.is_empty() {
            return Ok(0);
        }

        // P1-12 + PERF-05: Deterministically sort by `device_uuid ASC` (deduping to the newest
        // entry per device) and execute in batched `UNNEST` chunks with `ORDER BY d.id ASC
        // FOR NO KEY UPDATE` so concurrent cascading updates never invert lock order and
        // 10k-device Phase B flushes finish in milliseconds instead of 10k serial round trips.
        let mut by_id: std::collections::BTreeMap<Uuid, &DirtyPresence> =
            std::collections::BTreeMap::new();
        for entry in updates {
            let Some(binding) = &entry.binding else {
                continue;
            };
            let Ok(device_uuid) = Uuid::parse_str(binding.device_id.trim()) else {
                continue;
            };
            by_id
                .entry(device_uuid)
                .and_modify(|existing| {
                    if entry.last_seen_utc >= existing.last_seen_utc {
                        *existing = entry;
                    }
                })
                .or_insert(entry);
        }
        if by_id.is_empty() {
            return Ok(0);
        }

        let sorted: Vec<(Uuid, &DirtyPresence)> = by_id.into_iter().collect();
        let mut tx = self.pool.begin().await?;
        let mut count = 0usize;
        for chunk in sorted.chunks(BATCH_CHUNK) {
            let mut ids = Vec::with_capacity(chunk.len());
            let mut peer_ids = Vec::with_capacity(chunk.len());
            let mut versions = Vec::with_capacity(chunk.len());
            let mut last_ips = Vec::with_capacity(chunk.len());
            let mut last_seens = Vec::with_capacity(chunk.len());
            for (device_uuid, entry) in chunk {
                if let Some(binding) = &entry.binding {
                    ids.push(*device_uuid);
                    peer_ids.push(entry.peer_id.as_str());
                    versions.push(binding.binding_version);
                    last_ips.push(entry.last_ip.as_str());
                    last_seens.push(entry.last_seen_utc);
                }
            }
            let res = sqlx::query(
                "WITH batch AS (
                     SELECT id, peer_id, binding_version, last_ip, last_seen_at
                     FROM UNNEST($1::uuid[], $2::text[], $3::bigint[], $4::text[], $5::timestamptz[])
                          AS u(id, peer_id, binding_version, last_ip, last_seen_at)
                     ORDER BY id ASC
                 ),
                 locked AS (
                     SELECT d.id, b.last_ip, b.last_seen_at
                     FROM devices d
                     INNER JOIN batch b
                       ON d.id = b.id
                      AND d.peer_id = b.peer_id
                      AND d.peer_id_binding_version = b.binding_version
                     WHERE d.last_seen_at IS NULL OR d.last_seen_at <= b.last_seen_at
                     ORDER BY d.id ASC
                     FOR NO KEY UPDATE OF d
                 )
                 UPDATE devices d
                 SET last_ip = l.last_ip,
                     last_seen_at = l.last_seen_at,
                     updated_at = GREATEST(d.updated_at, l.last_seen_at)
                 FROM locked l
                 WHERE d.id = l.id",
            )
            .bind(&ids)
            .bind(&peer_ids)
            .bind(&versions)
            .bind(&last_ips)
            .bind(&last_seens)
            .execute(&mut *tx)
            .await?;
            count += res.rows_affected() as usize;
        }
        tx.commit().await?;
        Ok(count)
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
        let is_admin = requester.is_admin();
        let req_uid = parse_uuid(&requester.id, "requester.id")?;
        let status_mode: i32 = match status_filter {
            Some(1) => 1,
            Some(0) => 0,
            _ => -1,
        };

        let (total,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*)
             FROM devices d
             WHERE (
                 $1
                 OR d.owner_user_id = $2
                 OR d.device_group_id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = $2)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                        ))
                 )
             )
               AND (
                   $3 = -1
                   OR ($3 = 1 AND d.status != 'blocked')
                   OR ($3 = 0 AND d.status = 'blocked')
               )",
        )
        .bind(is_admin)
        .bind(req_uid)
        .bind(status_mode)
        .fetch_one(&self.pool)
        .await?;
        let Some(offset) = pagination.offset else {
            return Ok(Page {
                total: total.max(0) as u64,
                data: Vec::new(),
            });
        };

        let rows: Vec<PgDeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.peer_id_binding_version, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.http_last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.http_last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE (
                 $1
                 OR d.owner_user_id = $2
                 OR d.device_group_id IN (
                     SELECT a.device_group_id FROM device_group_acls a
                     WHERE (a.principal_type = 'user' AND a.principal_id = $2)
                        OR (a.principal_type = 'user_group' AND a.principal_id IN (
                            SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = $2
                        ))
                 )
             )
               AND (
                   $3 = -1
                   OR ($3 = 1 AND d.status != 'blocked')
                   OR ($3 = 0 AND d.status = 'blocked')
               )
             ORDER BY d.peer_id ASC
             LIMIT $4 OFFSET $5",
        )
        .bind(is_admin)
        .bind(req_uid)
        .bind(status_mode)
        .bind(pagination.limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(Page {
            total: total.max(0) as u64,
            data: rows.into_iter().map(Into::into).collect(),
        })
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
                .fetch_one(&self.pool)
                .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, name FROM device_groups ORDER BY name_norm ASC LIMIT $1 OFFSET $2",
            )
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(|(id, name)| DeviceGroupItem {
                        id: id.to_string(),
                        name,
                    })
                    .collect(),
            })
        } else {
            let uid = parse_uuid(&requester.id, "requester.id")?;
            let (total,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*)
                 FROM device_groups dg
                 WHERE dg.id IN (
                     SELECT acl.device_group_id FROM device_group_acls acl
                     WHERE (acl.principal_type = 'user' AND acl.principal_id = $1)
                        OR (acl.principal_type = 'user_group' AND acl.principal_id IN (
                            SELECT user_group_id FROM user_group_members WHERE user_id = $1
                        ))
                 )",
            )
            .bind(uid)
            .fetch_one(&self.pool)
            .await?;
            let Some(offset) = pagination.offset else {
                return Ok(Page {
                    total: total.max(0) as u64,
                    data: Vec::new(),
                });
            };
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT dg.id, dg.name
                 FROM device_groups dg
                 WHERE dg.id IN (
                     SELECT acl.device_group_id FROM device_group_acls acl
                     WHERE (acl.principal_type = 'user' AND acl.principal_id = $1)
                        OR (acl.principal_type = 'user_group' AND acl.principal_id IN (
                            SELECT user_group_id FROM user_group_members WHERE user_id = $1
                        ))
                 )
                 ORDER BY dg.name_norm ASC
                 LIMIT $2 OFFSET $3",
            )
            .bind(uid)
            .bind(pagination.limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows
                    .into_iter()
                    .map(|(id, name)| DeviceGroupItem {
                        id: id.to_string(),
                        name,
                    })
                    .collect(),
            })
        }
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
        let now = OffsetDateTime::now_utc();
        let owner_uid = match owner_user_id {
            Some(s) if !s.trim().is_empty() => Some(parse_uuid(s, "owner_user_id")?),
            _ => None,
        };
        let group_uid = match device_group_id {
            Some(s) if !s.trim().is_empty() => Some(parse_uuid(s, "device_group_id")?),
            _ => None,
        };
        let mut tx = self.pool.begin().await?;
        // P1-12: Pre-lock parent rows in strict L2 (users) -> L5 (device_groups) -> L6 (devices)
        // order so concurrent user/group deletions never deadlock via FK triggers.
        if let Some(uid) = owner_uid {
            let _: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM users WHERE id = $1 FOR KEY SHARE")
                    .bind(uid)
                    .fetch_optional(&mut *tx)
                    .await?;
        }
        if let Some(gid) = group_uid {
            let _: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM device_groups WHERE id = $1 FOR KEY SHARE")
                    .bind(gid)
                    .fetch_optional(&mut *tx)
                    .await?;
        }
        let res = sqlx::query(
            "UPDATE devices
             SET owner_user_id = $1, device_group_id = $2, alias = $3, status = $4, note = $5,
                 updated_at = GREATEST(updated_at, $6)
             WHERE peer_id = $7",
        )
        .bind(owner_uid)
        .bind(group_uid)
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
        crate::postgres::bump_device_identity_version_tx(&mut tx, now).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Idempotently imports peers from a native upstream `hbbs` `db_v2.sqlite3` database
    /// into PostgreSQL with exact F07 identity-conflict and GUID-rename parity.
    pub async fn import_hbbs_sqlite(
        &self,
        source_path: &Path,
        overwrite_pk: bool,
    ) -> Result<ImportHbbsSummary, StoreError> {
        if !source_path.exists() {
            return Err(StoreError::NotFound(format!(
                "hbbs database not found at {}",
                source_path.display()
            )));
        }

        let src_opts = SqliteConnectOptions::new()
            .filename(source_path)
            .read_only(true);
        let src_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(src_opts)
            .await?;

        let rows: Vec<HbbsPeerRow> =
            sqlx::query_as("SELECT guid, id, uuid, pk, status, note, info FROM peer")
                .fetch_all(&src_pool)
                .await?;
        src_pool.close().await;

        let mut summary = ImportHbbsSummary {
            total_rows: rows.len(),
            ..ImportHbbsSummary::default()
        };

        let now = OffsetDateTime::now_utc();

        for row in rows {
            let peer_id = row.id.trim().to_owned();
            if peer_id.is_empty() {
                continue;
            }
            let legacy_guid = row.guid.filter(|g| !g.is_empty());
            let hw_uuid = row.uuid.filter(|u| !u.is_empty());
            let pk = row.pk.filter(|p| p.len() == 32);
            let status = match row.status {
                Some(0) => "blocked",
                _ => "approved",
            };
            let note = row.note.filter(|s| !s.trim().is_empty());
            let info_json: Option<Value> = row
                .info
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            let last_ip = info_json
                .as_ref()
                .and_then(|v| v.get("ip").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);

            // N03: Process each imported peer in its own short atomic transaction using the
            // exact same per-peer advisory lock (`PEER_LOCK_PREFIX`) as `register_peer_pk_atomic`.
            // This guarantees:
            // 1. Mutual exclusion between online import and concurrent first-time signaling registration.
            // 2. Deadlock-free lexicographical dual-ID locking when a legacy GUID renames old_id -> new_id.
            // 3. Per-row isolation so any conflict never rolls back unrelated peers in the batch.
            let mut extra_lock_peer_id: Option<String> = if let Some(ref guid) = legacy_guid {
                sqlx::query_scalar::<_, String>(
                    "SELECT peer_id FROM devices WHERE legacy_guid = $1",
                )
                .bind(guid)
                .fetch_optional(&self.pool)
                .await?
                .filter(|old_id| old_id != &peer_id)
            } else {
                None
            };

            let mut attempts = 0u8;
            loop {
                attempts += 1;
                let mut tx = self.pool.begin().await?;

                let mut lock_ids = vec![peer_id.clone()];
                if let Some(ref old_id) = extra_lock_peer_id
                    && old_id != &peer_id
                {
                    lock_ids.push(old_id.clone());
                }
                lock_ids.sort();
                lock_ids.dedup();
                for id_to_lock in &lock_ids {
                    lock_peer_id_tx(&mut tx, id_to_lock).await?;
                }

                let by_peer_id: Option<ExistingImportDevice> = sqlx::query_as(
                    "SELECT id, peer_id, legacy_guid, hw_uuid, pk, last_ip, info_json, note
                     FROM devices WHERE peer_id = $1 FOR UPDATE",
                )
                .bind(&peer_id)
                .fetch_optional(&mut *tx)
                .await?;

                let by_guid: Option<ExistingImportDevice> = if let Some(ref guid) = legacy_guid {
                    sqlx::query_as(
                        "SELECT id, peer_id, legacy_guid, hw_uuid, pk, last_ip, info_json, note
                         FROM devices WHERE legacy_guid = $1 FOR UPDATE",
                    )
                    .bind(guid)
                    .fetch_optional(&mut *tx)
                    .await?
                } else {
                    None
                };

                // If a concurrent rename changed the peer_id associated with legacy_guid and we
                // didn't lock that old peer_id yet, retry once with both IDs locked in sorted order.
                if let Some(ref b) = by_guid
                    && !lock_ids.contains(&b.peer_id)
                    && attempts < 3
                {
                    extra_lock_peer_id = Some(b.peer_id.clone());
                    tx.rollback().await?;
                    continue;
                }

                let (existing, is_rename) = match (by_peer_id, by_guid) {
                    (None, None) => (None, false),
                    (Some(a), Some(b)) if a.id != b.id => {
                        tx.rollback().await?;
                        summary.skipped_identity_conflict += 1;
                        summary.conflict_peer_ids.push(peer_id);
                        break;
                    }
                    (Some(a), None)
                        if a.legacy_guid.is_some()
                            && legacy_guid.is_some()
                            && a.legacy_guid != legacy_guid =>
                    {
                        tx.rollback().await?;
                        summary.skipped_identity_conflict += 1;
                        summary.conflict_peer_ids.push(peer_id);
                        break;
                    }
                    (None, Some(b)) => (Some(b), true),
                    (Some(a), _) => (Some(a), false),
                };

                match existing {
                    None => {
                        let new_id = Uuid::now_v7();
                        let res = sqlx::query(
                            "INSERT INTO devices (
                                id, legacy_guid, peer_id, hw_uuid, pk, last_ip, info_json,
                                status, note, created_at, updated_at
                             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                        )
                        .bind(new_id)
                        .bind(&legacy_guid)
                        .bind(&peer_id)
                        .bind(&hw_uuid)
                        .bind(&pk)
                        .bind(&last_ip)
                        .bind(&info_json)
                        .bind(status)
                        .bind(&note)
                        .bind(now)
                        .bind(now)
                        .execute(&mut *tx)
                        .await;
                        match res {
                            Ok(_) => {
                                tx.commit().await?;
                                summary.inserted += 1;
                            }
                            Err(err) if is_pg_unique_violation(&err) => {
                                tx.rollback().await?;
                                // N03: A concurrent unauthenticated HTTP heartbeat/sysinfo may have
                                // inserted a bare telemetry row after our initial lookup. Retry the
                                // transaction to re-read and merge instead of falsely skipping as conflict.
                                if attempts < 3 {
                                    continue;
                                }
                                summary.skipped_identity_conflict += 1;
                                summary.conflict_peer_ids.push(peer_id);
                            }
                            Err(err) => return Err(StoreError::Sqlx(err)),
                        }
                    }
                    Some(ex) => {
                        let pk_differs = match (&ex.pk, &pk) {
                            (Some(a), Some(b)) => a != b,
                            _ => false,
                        };
                        if pk_differs && !overwrite_pk {
                            tx.rollback().await?;
                            summary.skipped_pk_conflict += 1;
                            summary.conflict_peer_ids.push(peer_id);
                            break;
                        }

                        let next_peer_id = if is_rename {
                            peer_id.clone()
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
                            tx.rollback().await?;
                            summary.skipped_unchanged += 1;
                            break;
                        }

                        let binding_bump: i64 = i64::from(is_rename);
                        let res = sqlx::query(
                            "UPDATE devices
                             SET peer_id = $1,
                                 peer_id_binding_version = peer_id_binding_version + $2,
                                 legacy_guid = $3,
                                 hw_uuid = $4,
                                 pk = $5,
                                 last_ip = $6,
                                 info_json = $7,
                                 note = $8,
                                 updated_at = GREATEST(updated_at, $9)
                             WHERE id = $10",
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
                        .bind(ex.id)
                        .execute(&mut *tx)
                        .await;
                        match res {
                            Ok(_) => {
                                if is_rename {
                                    crate::postgres::bump_device_identity_version_tx(&mut tx, now)
                                        .await?;
                                }
                                tx.commit().await?;
                                if is_rename {
                                    summary.renamed += 1;
                                } else {
                                    summary.updated += 1;
                                }
                            }
                            Err(err) if is_pg_unique_violation(&err) => {
                                tx.rollback().await?;
                                summary.skipped_identity_conflict += 1;
                                summary.conflict_peer_ids.push(peer_id);
                            }
                            Err(err) => return Err(StoreError::Sqlx(err)),
                        }
                    }
                }
                break;
            }
        }

        Ok(summary)
    }
}
