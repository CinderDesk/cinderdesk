use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub total: u64,
    pub data: Vec<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub role: String,
    pub is_active: bool,
    pub totp_enabled: bool,
    pub token_version: i64,
    pub note: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl User {
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

#[derive(Debug, Clone)]
pub struct CreateUserInput {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub role: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    pub token_id: String,
    pub user: User,
    pub peer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateTokenInput {
    pub user_id: String,
    pub expected_token_version: i64,
    pub token_hash: String,
    pub scope: String,
    pub peer_id: Option<String>,
    pub device_uuid: Option<Vec<u8>>,
    pub device_info_json: Option<String>,
    pub created_ip: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub legacy_guid: Option<Vec<u8>>,
    pub peer_id: String,
    pub peer_id_binding_version: i64,
    pub hw_uuid: Option<Vec<u8>>,
    pub pk: Option<Vec<u8>>,
    pub owner_user_id: Option<String>,
    pub owner_username: Option<String>,
    pub device_group_id: Option<String>,
    pub device_group_name: Option<String>,
    pub alias: Option<String>,
    pub hostname: Option<String>,
    pub os_username: Option<String>,
    pub platform: Option<String>,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub client_version: Option<String>,
    pub last_ip: Option<String>,
    pub http_last_ip: Option<String>,
    pub mac_address: Option<String>,
    pub info_json: Option<Value>,
    pub status: String,
    pub note: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub http_last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct SysinfoTelemetry {
    pub peer_id: String,
    pub hostname: Option<String>,
    pub os_username: Option<String>,
    pub platform: Option<String>,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub client_version: Option<String>,
    pub mac_address: Option<String>,
    pub http_last_ip: Option<String>,
    pub info_json: Option<String>,
}

/// Read-only master-key canary verification outcome for `cinderdesk doctor` (N08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryCheckStatus {
    /// Database file or schema does not yet exist / has no canary or encrypted data.
    Uninitialized,
    /// Provided master key successfully decrypted the stored canary (or sample encrypted row).
    Verified,
    /// Database already contains a canary or encrypted credentials, but no master key was available.
    MissingMasterKey,
    /// Stored canary is corrupted/NULL or cannot be decrypted by the provided master key.
    Mismatch(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceGroupItem {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookProfile {
    pub guid: String,
    pub name: String,
    pub owner: String,
    pub note: Option<String>,
    pub rule: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookTag {
    pub name: String,
    pub color: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookPeer {
    pub id: String,
    pub peer_id: String,
    pub alias: String,
    pub username: String,
    pub hostname: String,
    pub platform: String,
    pub hash: String,
    pub password: String,
    pub force_always_relay: bool,
    pub rdp_port: String,
    pub rdp_username: String,
    pub note: String,
    pub tags: Vec<String>,
    pub same_server: bool,
}

#[derive(Debug, Clone)]
pub struct AddAbPeerInput {
    pub peer_id: String,
    pub alias: Option<String>,
    pub username: Option<String>,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub password_hash: Option<String>,
    pub password_plain: Option<String>,
    pub force_always_relay: bool,
    pub rdp_port: Option<String>,
    pub rdp_username: Option<String>,
    pub note: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateAbPeerInput {
    pub peer_id: String,
    pub alias: Option<String>,
    pub username: Option<String>,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub password_hash: Option<String>,
    pub password_plain: Option<String>,
    pub force_always_relay: Option<bool>,
    pub rdp_port: Option<String>,
    pub rdp_username: Option<String>,
    pub note: Option<String>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct ConnAuditInput {
    pub target_peer_id: String,
    pub target_hw_uuid: Option<Vec<u8>>,
    pub conn_id: Option<String>,
    pub session_id: Option<String>,
    pub client_nonce: Option<String>,
    pub conn_type: Option<i32>,
    pub action: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_name: Option<String>,
    pub source_ip: Option<String>,
    pub info_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FileAuditInput {
    pub target_peer_id: String,
    pub target_hw_uuid: Option<Vec<u8>>,
    pub conn_id: Option<String>,
    pub client_nonce: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_ip: Option<String>,
    pub direction: i32,
    pub is_file: bool,
    pub path: String,
    pub files_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SecurityAuditInput<'a> {
    pub event_type: &'a str,
    pub actor_user_id: Option<&'a str>,
    pub actor_username: Option<&'a str>,
    pub actor_ip: Option<&'a str>,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub metadata_json: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionAuditRecord {
    pub id: String,
    pub conn_id: Option<String>,
    pub session_id: Option<String>,
    pub relay_uuid: Option<String>,
    pub client_nonce: Option<String>,
    pub source: String,
    pub conn_type: Option<i32>,
    pub action: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_name: Option<String>,
    pub source_ip: Option<String>,
    pub target_peer_id: String,
    pub actor_user_id: Option<String>,
    pub relay_mode: Option<String>,
    pub bytes_tx: Option<i64>,
    pub bytes_rx: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub opened_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub closed_at: Option<OffsetDateTime>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAuditRecord {
    pub id: String,
    pub conn_id: Option<String>,
    pub client_nonce: Option<String>,
    pub source_peer_id: Option<String>,
    pub source_ip: Option<String>,
    pub target_peer_id: String,
    pub direction: i32,
    pub is_file: bool,
    pub path: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportHbbsSummary {
    pub total_rows: usize,
    pub inserted: usize,
    pub updated: usize,
    pub renamed: usize,
    pub skipped_unchanged: usize,
    pub skipped_pk_conflict: usize,
    pub skipped_identity_conflict: usize,
    pub conflict_peer_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct WalCheckpointReport {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateUserAdminInput {
    pub email: Option<Option<String>>,
    pub display_name: Option<Option<String>>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub note: Option<Option<String>>,
    pub password_hash: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExpectedDeviceBinding {
    pub device_id: Option<String>,
    pub binding_version: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateDeviceAdminInput {
    pub alias: Option<Option<String>>,
    pub owner_user_id: Option<Option<String>>,
    pub device_group_id: Option<Option<String>>,
    pub status: Option<String>,
    pub note: Option<Option<String>>,
    pub expected_device_id: Option<String>,
    pub expected_binding_version: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DeviceSummaryCounts {
    pub total: u64,
    pub approved: u64,
    pub pending: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditRecord {
    pub id: String,
    pub event_type: String,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    pub actor_ip: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub metadata_json: Option<Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn optional_timestamp_fields_accept_omitted_null_and_rfc3339() {
        let ts = "2026-11-24T10:30:00Z";

        // User.last_login_at: omitted, explicit null, and valid RFC 3339
        let user_omitted: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is omitted");
        assert!(user_omitted.last_login_at.is_none());

        let user_null: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "last_login_at": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is null");
        assert!(user_null.last_login_at.is_none());

        let user_some: User = serde_json::from_value(json!({
            "id": "u1",
            "username": "alice",
            "email": null,
            "display_name": null,
            "password_hash": null,
            "role": "admin",
            "is_active": true,
            "totp_enabled": false,
            "token_version": 1,
            "note": null,
            "last_login_at": ts,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("User should deserialize when last_login_at is valid RFC 3339");
        assert_eq!(user_some.last_login_at, Some(user_some.created_at));

        // Device.last_seen_at & http_last_seen_at: omitted, explicit null, and valid RFC 3339
        let device_omitted: Device = serde_json::from_value(json!({
            "id": "d1",
            "legacy_guid": null,
            "peer_id": "900000001",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("Device should deserialize when optional timestamps are omitted");
        assert!(device_omitted.last_seen_at.is_none());
        assert!(device_omitted.http_last_seen_at.is_none());

        let device_some: Device = serde_json::from_value(json!({
            "id": "d1",
            "legacy_guid": null,
            "peer_id": "900000001",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "last_seen_at": null,
            "http_last_seen_at": ts,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect("Device should deserialize when optional timestamps are null or RFC 3339");
        assert!(device_some.last_seen_at.is_none());
        assert_eq!(device_some.http_last_seen_at, Some(device_some.created_at));

        // Complementary combination: last_seen_at = Some(ts) while http_last_seen_at = explicit null
        let device_alt: Device = serde_json::from_value(json!({
            "id": "d2",
            "legacy_guid": null,
            "peer_id": "900000002",
            "peer_id_binding_version": 1,
            "hw_uuid": null,
            "pk": null,
            "owner_user_id": null,
            "owner_username": null,
            "device_group_id": null,
            "device_group_name": null,
            "alias": null,
            "hostname": null,
            "os_username": null,
            "platform": null,
            "os": null,
            "cpu": null,
            "memory": null,
            "client_version": null,
            "last_ip": null,
            "http_last_ip": null,
            "mac_address": null,
            "info_json": null,
            "status": "approved",
            "note": null,
            "last_seen_at": ts,
            "http_last_seen_at": null,
            "created_at": ts,
            "updated_at": ts
        }))
        .expect(
            "Device should deserialize when last_seen_at is RFC 3339 and http_last_seen_at is null",
        );
        assert_eq!(device_alt.last_seen_at, Some(device_alt.created_at));
        assert!(device_alt.http_last_seen_at.is_none());

        // ConnectionAuditRecord.closed_at: omitted, explicit null, and valid RFC 3339
        let audit_omitted: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "duration_ms": null
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is omitted");
        assert!(audit_omitted.closed_at.is_none());

        let audit_null: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "closed_at": null,
            "duration_ms": null
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is null");
        assert!(audit_null.closed_at.is_none());

        let audit_some: ConnectionAuditRecord = serde_json::from_value(json!({
            "id": "a1",
            "conn_id": null,
            "session_id": null,
            "relay_uuid": null,
            "client_nonce": null,
            "source": "relay",
            "conn_type": null,
            "action": null,
            "source_peer_id": null,
            "source_name": null,
            "source_ip": null,
            "target_peer_id": "900000001",
            "actor_user_id": null,
            "relay_mode": null,
            "bytes_tx": null,
            "bytes_rx": null,
            "opened_at": ts,
            "closed_at": ts,
            "duration_ms": 0
        }))
        .expect("ConnectionAuditRecord should deserialize when closed_at is valid RFC 3339");
        assert_eq!(audit_some.closed_at, Some(audit_some.opened_at));
    }
}
