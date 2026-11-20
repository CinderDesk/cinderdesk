use crate::error::StoreError;
use crate::models::{Device, DeviceGroupItem, ImportHbbsSummary, Page, SysinfoTelemetry, User};
use crate::sqlite::{SqliteStore, dt_to_ms, ms_to_dt, now_ms};
use chrono::{DateTime, Utc};
use cinder_core::PeerRecord;
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{FromRow, Row};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug)]
struct PeerCoreRow {
    peer_id: String,
    hw_uuid: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    last_ip: Option<String>,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for PeerCoreRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            peer_id: row.try_get("peer_id")?,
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
    mac_address: Option<String>,
    info_json: Option<String>,
    status: String,
    note: Option<String>,
    last_seen_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

impl<'r> FromRow<'r, SqliteRow> for DeviceJoinedRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            legacy_guid: row.try_get("legacy_guid")?,
            peer_id: row.try_get("peer_id")?,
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
            mac_address: row.try_get("mac_address")?,
            info_json: row.try_get("info_json")?,
            status: row.try_get("status")?,
            note: row.try_get("note")?,
            last_seen_at: row.try_get("last_seen_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl From<DeviceJoinedRow> for Device {
    fn from(r: DeviceJoinedRow) -> Self {
        Self {
            id: r.id,
            legacy_guid: r.legacy_guid,
            peer_id: r.peer_id,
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
            mac_address: r.mac_address,
            info_json: r
                .info_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok()),
            status: r.status,
            note: r.note,
            last_seen_at: r.last_seen_at.map(ms_to_dt),
            created_at: ms_to_dt(r.created_at),
            updated_at: ms_to_dt(r.updated_at),
        }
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

impl SqliteStore {
    pub async fn get_peer_record(&self, peer_id: &str) -> Result<Option<PeerRecord>, StoreError> {
        let row: Option<PeerCoreRow> = sqlx::query_as(
            "SELECT peer_id, hw_uuid, pk, last_ip, updated_at
             FROM devices WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&self.read_pool)
        .await?;

        Ok(row.map(|r| PeerRecord {
            peer_id: r.peer_id,
            hw_uuid: r.hw_uuid.unwrap_or_default(),
            pk: r.pk.unwrap_or_default(),
            last_ip: r.last_ip.unwrap_or_default(),
            updated_at: ms_to_dt(r.updated_at),
        }))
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
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, pk, last_ip, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hw_uuid = COALESCE(excluded.hw_uuid, devices.hw_uuid),
                pk = COALESCE(excluded.pk, devices.pk),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                last_seen_at = excluded.last_seen_at,
                updated_at = excluded.updated_at",
        )
        .bind(&new_id)
        .bind(&record.peer_id)
        .bind(&hw_uuid)
        .bind(&pk)
        .bind(&last_ip)
        .bind(now)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_device_by_peer_id(&self, peer_id: &str) -> Result<Option<Device>, StoreError> {
        let row: Option<DeviceJoinedRow> = sqlx::query_as(
            "SELECT d.id, d.legacy_guid, d.peer_id, d.hw_uuid, d.pk,
                    d.owner_user_id, u.username AS owner_username,
                    d.device_group_id, dg.name AS device_group_name,
                    d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                    d.client_version, d.last_ip, d.mac_address, d.info_json,
                    d.status, d.note, d.last_seen_at, d.created_at, d.updated_at
             FROM devices d
             LEFT JOIN users u ON u.id = d.owner_user_id
             LEFT JOIN device_groups dg ON dg.id = d.device_group_id
             WHERE d.peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(&self.read_pool)
        .await?;
        Ok(row.map(Into::into))
    }

    /// Updates hardware/OS telemetry from unauthenticated `/api/sysinfo`.
    ///
    /// Security invariant: NEVER overwrites admin-assigned `owner_user_id`,
    /// `device_group_id`, `alias`, `status`, `note`, or existing `pk`.
    pub async fn update_sysinfo_telemetry(&self, t: SysinfoTelemetry) -> Result<(), StoreError> {
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();

        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, hostname, os_username, platform, os, cpu, memory,
                client_version, last_ip, info_json, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hw_uuid = COALESCE(devices.hw_uuid, excluded.hw_uuid),
                hostname = COALESCE(excluded.hostname, devices.hostname),
                os_username = COALESCE(excluded.os_username, devices.os_username),
                platform = COALESCE(excluded.platform, devices.platform),
                os = COALESCE(excluded.os, devices.os),
                cpu = COALESCE(excluded.cpu, devices.cpu),
                memory = COALESCE(excluded.memory, devices.memory),
                client_version = COALESCE(excluded.client_version, devices.client_version),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                info_json = COALESCE(excluded.info_json, devices.info_json),
                last_seen_at = excluded.last_seen_at,
                updated_at = excluded.updated_at",
        )
        .bind(&new_id)
        .bind(&t.peer_id)
        .bind(&t.hw_uuid)
        .bind(&t.hostname)
        .bind(&t.os_username)
        .bind(&t.platform)
        .bind(&t.os)
        .bind(&t.cpu)
        .bind(&t.memory)
        .bind(&t.client_version)
        .bind(&t.last_ip)
        .bind(&t.info_json)
        .bind(now)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Updates `last_seen_at` / `last_ip` from `/api/heartbeat` without touching ownership or policy.
    pub async fn update_heartbeat_telemetry(
        &self,
        peer_id: &str,
        hw_uuid: Option<&[u8]>,
        last_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let new_id = Uuid::now_v7().to_string();
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO devices (
                id, peer_id, hw_uuid, last_ip, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                hw_uuid = COALESCE(devices.hw_uuid, excluded.hw_uuid),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                last_seen_at = excluded.last_seen_at,
                updated_at = excluded.updated_at",
        )
        .bind(&new_id)
        .bind(peer_id)
        .bind(hw_uuid)
        .bind(last_ip)
        .bind(now)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Coalesced batch flush of dirty in-memory `RuntimeHub` presence records (60s cadence + Phase B shutdown).
    pub async fn flush_presence_batch(
        &self,
        updates: &[(String, String, DateTime<Utc>)],
    ) -> Result<usize, StoreError> {
        if updates.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_write().await?;
        let mut count = 0usize;
        for (peer_id, last_ip, last_seen) in updates {
            let ms = dt_to_ms(*last_seen);
            let res = sqlx::query(
                "UPDATE devices
                 SET last_ip = ?, last_seen_at = ?, updated_at = ?
                 WHERE peer_id = ?",
            )
            .bind(last_ip)
            .bind(ms)
            .bind(ms)
            .bind(peer_id)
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
             SET owner_user_id = ?, device_group_id = ?, alias = ?, status = ?, note = ?, updated_at = ?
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
            return Err(StoreError::NotFound(format!("device {peer_id}")));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_accessible_peers(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<Device>, StoreError> {
        let page = current.max(1);
        let clamped_size = page_size.clamp(1, 200);
        let limit = clamped_size as i64;
        let offset = ((page - 1) * clamped_size) as i64;

        if requester.is_admin() {
            let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices")
                .fetch_one(&self.read_pool)
                .await?;
            let rows: Vec<DeviceJoinedRow> = sqlx::query_as(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 ORDER BY d.peer_id ASC
                 LIMIT ? OFFSET ?",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.read_pool)
            .await?;
            Ok(Page {
                total: total.max(0) as u64,
                data: rows.into_iter().map(Into::into).collect(),
            })
        } else {
            let (total,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM devices
                 WHERE owner_user_id = ?
                    OR device_group_id IN (
                        SELECT a.device_group_id FROM device_group_acls a
                        WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                           OR (a.principal_type = 'user_group' AND a.principal_id IN (
                               SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                           ))
                    )",
            )
            .bind(&requester.id)
            .bind(&requester.id)
            .bind(&requester.id)
            .fetch_one(&self.read_pool)
            .await?;

            let rows: Vec<DeviceJoinedRow> = sqlx::query_as(
                "SELECT d.id, d.legacy_guid, d.peer_id, d.hw_uuid, d.pk,
                        d.owner_user_id, u.username AS owner_username,
                        d.device_group_id, dg.name AS device_group_name,
                        d.alias, d.hostname, d.os_username, d.platform, d.os, d.cpu, d.memory,
                        d.client_version, d.last_ip, d.mac_address, d.info_json,
                        d.status, d.note, d.last_seen_at, d.created_at, d.updated_at
                 FROM devices d
                 LEFT JOIN users u ON u.id = d.owner_user_id
                 LEFT JOIN device_groups dg ON dg.id = d.device_group_id
                 WHERE d.owner_user_id = ?
                    OR d.device_group_id IN (
                        SELECT a.device_group_id FROM device_group_acls a
                        WHERE (a.principal_type = 'user' AND a.principal_id = ?)
                           OR (a.principal_type = 'user_group' AND a.principal_id IN (
                               SELECT m.user_group_id FROM user_group_members m WHERE m.user_id = ?
                           ))
                    )
                 ORDER BY d.peer_id ASC
                 LIMIT ? OFFSET ?",
            )
            .bind(&requester.id)
            .bind(&requester.id)
            .bind(&requester.id)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.read_pool)
            .await?;

            Ok(Page {
                total: total.max(0) as u64,
                data: rows.into_iter().map(Into::into).collect(),
            })
        }
    }

    pub async fn list_accessible_device_groups(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<DeviceGroupItem>, StoreError> {
        let page = current.max(1);
        let clamped_size = page_size.clamp(1, 200);
        let limit = clamped_size as i64;
        let offset = ((page - 1) * clamped_size) as i64;

        if requester.is_admin() {
            let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM device_groups")
                .fetch_one(&self.read_pool)
                .await?;
            let rows: Vec<DeviceGroupRow> = sqlx::query_as(
                "SELECT id, name FROM device_groups ORDER BY name_norm ASC LIMIT ? OFFSET ?",
            )
            .bind(limit)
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
            .bind(limit)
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

    /// Idempotently imports peers from an upstream `rustdesk-server` `db_v2.sqlite3` database.
    ///
    /// Preserves the original 16-byte `guid` in `devices.legacy_guid` while assigning a
    /// new internal UUIDv7 `devices.id`. If an existing `peer_id` has a conflicting `pk`,
    /// the row is skipped and reported unless `overwrite_pk` is explicitly `true`.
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
            let status = match row.status {
                Some(0) => "blocked",
                _ => "approved",
            };

            type ExistingPeerKeys = (String, Option<Vec<u8>>, Option<Vec<u8>>);
            let existing: Option<ExistingPeerKeys> =
                sqlx::query_as("SELECT id, legacy_guid, pk FROM devices WHERE peer_id = ?")
                    .bind(&row.id)
                    .fetch_optional(&mut *tx)
                    .await?;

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
                    .bind(&row.note)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                    summary.inserted += 1;
                }
                Some((existing_id, existing_guid, existing_pk)) => {
                    let pk_differs = match (&existing_pk, &pk) {
                        (Some(a), Some(b)) => a != b,
                        _ => false,
                    };
                    if pk_differs && !overwrite_pk {
                        summary.skipped_pk_conflict += 1;
                        summary.conflict_peer_ids.push(row.id);
                        continue;
                    }
                    if !pk_differs && existing_guid == legacy_guid && existing_pk == pk {
                        summary.skipped_unchanged += 1;
                        continue;
                    }
                    sqlx::query(
                        "UPDATE devices
                         SET legacy_guid = COALESCE(devices.legacy_guid, ?),
                             hw_uuid = COALESCE(?, devices.hw_uuid),
                             pk = COALESCE(?, devices.pk),
                             last_ip = COALESCE(?, devices.last_ip),
                             info_json = COALESCE(?, devices.info_json),
                             note = COALESCE(?, devices.note),
                             updated_at = ?
                         WHERE id = ?",
                    )
                    .bind(&legacy_guid)
                    .bind(&hw_uuid)
                    .bind(&pk)
                    .bind(&last_ip)
                    .bind(&info_json)
                    .bind(&row.note)
                    .bind(now)
                    .bind(&existing_id)
                    .execute(&mut *tx)
                    .await?;
                    summary.updated += 1;
                }
            }
        }

        tx.commit().await?;
        Ok(summary)
    }
}
