use crate::error::StoreError;
use crate::models::{
    AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag, AuthenticatedClient,
    CanaryCheckStatus, ConnAuditInput, ConnectionAuditRecord, CreateTokenInput, CreateUserInput,
    Device, DeviceGroupItem, DeviceSummaryCounts, ExpectedDeviceBinding, FileAuditInput,
    FileAuditRecord, ImportHbbsSummary, Page, SecurityAuditInput, SecurityAuditRecord,
    SysinfoTelemetry, UpdateAbPeerInput, UpdateDeviceAdminInput, UpdateUserAdminInput, User,
    WalCheckpointReport,
};
use crate::postgres::{PgLeaderLock, PgStore};
use crate::sqlite::SqliteStore;
use chrono::{DateTime, Utc};
use cinder_core::{
    CompletedSession, CoreError, CryptoEnvelope, DirtyPresence, PeerBinding, PeerRecord, PeerStore,
    Principal, RegisterPkOutcome,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

/// Zero-overhead dual-engine storage dispatcher (`ARCHITECTURE.md` §5.1).
/// No `sqlx::AnyPool`, no `#[async_trait]` heap boxing — static enum dispatch via `delegate_store!`.
#[derive(Clone, Debug)]
pub enum Store {
    Sqlite(SqliteStore),
    Postgres(PgStore),
}

macro_rules! delegate_store {
    ($self:expr, $method:ident ( $($arg:expr),* $(,)? )) => {
        match $self {
            Store::Sqlite(s) => s.$method($($arg),*).await,
            Store::Postgres(p) => p.$method($($arg),*).await,
        }
    };
}

impl Store {
    /// Connects to either PostgreSQL (`postgres://` or `postgresql://`) or a local SQLite file
    /// (`sqlite://...` or filesystem path).
    pub async fn connect(database_url: &str, envelope: CryptoEnvelope) -> Result<Self, StoreError> {
        let trimmed = database_url.trim();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            let pg = PgStore::connect(trimmed, envelope).await?;
            Ok(Self::Postgres(pg))
        } else {
            let path_str = trimmed
                .strip_prefix("sqlite://")
                .or_else(|| trimmed.strip_prefix("sqlite:"))
                .unwrap_or(trimmed);
            let sq = SqliteStore::connect_file(Path::new(path_str), envelope).await?;
            Ok(Self::Sqlite(sq))
        }
    }

    pub async fn connect_sqlite_file(
        path: &Path,
        envelope: CryptoEnvelope,
    ) -> Result<Self, StoreError> {
        let sq = SqliteStore::connect_file(path, envelope).await?;
        Ok(Self::Sqlite(sq))
    }

    pub async fn connect_postgres(
        database_url: &str,
        envelope: CryptoEnvelope,
    ) -> Result<Self, StoreError> {
        let pg = PgStore::connect(database_url, envelope).await?;
        Ok(Self::Postgres(pg))
    }

    #[must_use]
    pub fn engine_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    /// Returns per-store `(tag_queries_executed, tag_rows_fetched)` counts for `list_ab_peers`.
    #[must_use]
    pub fn ab_tag_query_stats(&self) -> (u64, u64) {
        match self {
            Self::Sqlite(s) => s.ab_tag_query_stats(),
            Self::Postgres(p) => p.ab_tag_query_stats(),
        }
    }

    #[must_use]
    pub fn is_postgres(&self) -> bool {
        matches!(self, Self::Postgres(_))
    }

    #[must_use]
    pub fn as_sqlite(&self) -> Option<&SqliteStore> {
        match self {
            Self::Sqlite(s) => Some(s),
            Self::Postgres(_) => None,
        }
    }

    #[must_use]
    pub fn as_postgres(&self) -> Option<&PgStore> {
        match self {
            Self::Postgres(p) => Some(p),
            Self::Sqlite(_) => None,
        }
    }

    pub async fn acquire_pg_leader_lock(&self) -> Result<Option<PgLeaderLock>, StoreError> {
        match self {
            Self::Sqlite(_) => Ok(None),
            Self::Postgres(pg) => Ok(Some(pg.acquire_leader_lock().await?)),
        }
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        delegate_store!(self, migrate())
    }

    pub async fn verify_or_init_master_key_canary(&self) -> Result<(), StoreError> {
        delegate_store!(self, verify_or_init_master_key_canary())
    }

    /// Strictly read-only connectivity & master-key canary check for `cinderdesk doctor` (N08).
    /// Never creates a SQLite file, never runs migrations, and never writes rows.
    pub async fn verify_master_key_canary_readonly(
        database_url: &str,
        envelope: Option<&CryptoEnvelope>,
    ) -> Result<CanaryCheckStatus, StoreError> {
        let trimmed = database_url.trim();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            PgStore::verify_master_key_canary_readonly(trimmed, envelope).await
        } else {
            let path_str = trimmed
                .strip_prefix("sqlite://")
                .or_else(|| trimmed.strip_prefix("sqlite:"))
                .unwrap_or(trimmed);
            SqliteStore::verify_master_key_canary_readonly(Path::new(path_str), envelope).await
        }
    }

    pub async fn health_check(&self) -> Result<(), StoreError> {
        delegate_store!(self, health_check())
    }

    pub async fn wal_checkpoint_truncate(&self) -> Result<Option<WalCheckpointReport>, StoreError> {
        match self {
            Self::Sqlite(s) => Ok(Some(s.wal_checkpoint_truncate().await?)),
            Self::Postgres(_) => Ok(None),
        }
    }

    pub async fn wal_checkpoint_truncate_bounded(
        &self,
        busy_timeout: Duration,
    ) -> Result<Option<WalCheckpointReport>, StoreError> {
        match self {
            Self::Sqlite(s) => Ok(Some(s.wal_checkpoint_truncate_bounded(busy_timeout).await?)),
            Self::Postgres(_) => Ok(None),
        }
    }

    pub async fn close(&self) {
        delegate_store!(self, close())
    }

    // -----------------------------------------------------------------------
    // Users & Client Tokens
    // -----------------------------------------------------------------------

    pub async fn create_user(&self, input: CreateUserInput) -> Result<User, StoreError> {
        delegate_store!(self, create_user(input))
    }

    pub async fn create_user_with_audit(
        &self,
        input: CreateUserInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(self, create_user_with_audit(input, audit))
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        delegate_store!(self, get_user_by_username(username))
    }

    pub async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>, StoreError> {
        delegate_store!(self, get_user_by_id(user_id))
    }

    pub async fn update_user_last_login(&self, user_id: &str) -> Result<(), StoreError> {
        delegate_store!(self, update_user_last_login(user_id))
    }

    pub async fn ensure_bootstrap_admin(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, StoreError> {
        delegate_store!(self, ensure_bootstrap_admin(username, password))
    }

    pub async fn list_accessible_users(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        delegate_store!(self, list_accessible_users(requester, current, page_size))
    }

    pub async fn create_access_token(&self, input: CreateTokenInput) -> Result<String, StoreError> {
        delegate_store!(self, create_access_token(input))
    }

    pub async fn authenticate_client_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthenticatedClient>, StoreError> {
        delegate_store!(self, authenticate_client_token(token_hash))
    }

    pub async fn revoke_token_by_hash(&self, token_hash: &str) -> Result<bool, StoreError> {
        delegate_store!(self, revoke_token_by_hash(token_hash))
    }

    // -----------------------------------------------------------------------
    // Devices & Presence
    // -----------------------------------------------------------------------

    pub async fn get_peer_record(&self, peer_id: &str) -> Result<Option<PeerRecord>, StoreError> {
        delegate_store!(self, get_peer_record(peer_id))
    }

    pub async fn upsert_peer_record(&self, record: PeerRecord) -> Result<(), StoreError> {
        delegate_store!(self, upsert_peer_record(record))
    }

    pub async fn register_peer_pk_atomic(
        &self,
        record: PeerRecord,
    ) -> Result<RegisterPkOutcome, StoreError> {
        delegate_store!(self, register_peer_pk_atomic(record))
    }

    pub async fn register_peer_pk_atomic_bound(
        &self,
        record: PeerRecord,
    ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), StoreError> {
        delegate_store!(self, register_peer_pk_atomic_bound(record))
    }

    pub async fn get_device_by_peer_id(&self, peer_id: &str) -> Result<Option<Device>, StoreError> {
        delegate_store!(self, get_device_by_peer_id(peer_id))
    }

    pub async fn update_sysinfo_telemetry(&self, t: SysinfoTelemetry) -> Result<(), StoreError> {
        delegate_store!(self, update_sysinfo_telemetry(t))
    }

    pub async fn update_heartbeat_telemetry(
        &self,
        peer_id: &str,
        http_last_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_heartbeat_telemetry(peer_id, http_last_ip))
    }

    pub async fn flush_presence_batch(
        &self,
        updates: &[DirtyPresence],
    ) -> Result<usize, StoreError> {
        delegate_store!(self, flush_presence_batch(updates))
    }

    pub async fn list_accessible_peers(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
        status_filter: Option<i32>,
    ) -> Result<Page<Device>, StoreError> {
        delegate_store!(
            self,
            list_accessible_peers(requester, current, page_size, status_filter)
        )
    }

    pub async fn list_accessible_device_groups(
        &self,
        requester: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<DeviceGroupItem>, StoreError> {
        delegate_store!(
            self,
            list_accessible_device_groups(requester, current, page_size)
        )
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
        delegate_store!(
            self,
            assign_device_admin_metadata(
                peer_id,
                owner_user_id,
                device_group_id,
                alias,
                status,
                note
            )
        )
    }

    pub async fn import_hbbs_sqlite(
        &self,
        source_path: &Path,
        overwrite_pk: bool,
    ) -> Result<ImportHbbsSummary, StoreError> {
        delegate_store!(self, import_hbbs_sqlite(source_path, overwrite_pk))
    }

    // -----------------------------------------------------------------------
    // Address Books
    // -----------------------------------------------------------------------

    pub async fn get_or_create_personal_ab(&self, user: &User) -> Result<String, StoreError> {
        delegate_store!(self, get_or_create_personal_ab(user))
    }

    pub async fn list_shared_ab_profiles(
        &self,
        user: &User,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookProfile>, StoreError> {
        delegate_store!(self, list_shared_ab_profiles(user, current, page_size))
    }

    pub async fn authorize_ab_access(&self, user: &User, ab_guid: &str) -> Result<i32, StoreError> {
        delegate_store!(self, authorize_ab_access(user, ab_guid))
    }

    pub async fn list_ab_peers(
        &self,
        user: &User,
        ab_guid: &str,
        current: u64,
        page_size: u64,
    ) -> Result<Page<AddressBookPeer>, StoreError> {
        delegate_store!(self, list_ab_peers(user, ab_guid, current, page_size))
    }

    pub async fn add_ab_peer(
        &self,
        user: &User,
        ab_guid: &str,
        input: AddAbPeerInput,
    ) -> Result<(), StoreError> {
        delegate_store!(self, add_ab_peer(user, ab_guid, input))
    }

    pub async fn update_ab_peer(
        &self,
        user: &User,
        ab_guid: &str,
        input: UpdateAbPeerInput,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_ab_peer(user, ab_guid, input))
    }

    pub async fn delete_ab_peers(
        &self,
        user: &User,
        ab_guid: &str,
        peer_ids: &[String],
    ) -> Result<(), StoreError> {
        delegate_store!(self, delete_ab_peers(user, ab_guid, peer_ids))
    }

    pub async fn list_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<Vec<AddressBookTag>, StoreError> {
        delegate_store!(self, list_ab_tags(user, ab_guid))
    }

    pub async fn add_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
    ) -> Result<(), StoreError> {
        delegate_store!(self, add_ab_tag(user, ab_guid, name, color))
    }

    pub async fn rename_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: &str,
    ) -> Result<(), StoreError> {
        delegate_store!(self, rename_ab_tag(user, ab_guid, old_name, new_name))
    }

    pub async fn update_ab_tag_color(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_ab_tag_color(user, ab_guid, name, color))
    }

    pub async fn delete_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
    ) -> Result<(), StoreError> {
        delegate_store!(self, delete_ab_tags(user, ab_guid, names))
    }

    // -----------------------------------------------------------------------
    // Audits
    // -----------------------------------------------------------------------

    pub async fn record_conn_audit(&self, input: ConnAuditInput) -> Result<bool, StoreError> {
        delegate_store!(self, record_conn_audit(input))
    }

    pub async fn record_completed_relay_session(
        &self,
        session: &CompletedSession,
    ) -> Result<(), StoreError> {
        delegate_store!(self, record_completed_relay_session(session))
    }

    pub async fn record_file_audit(&self, input: FileAuditInput) -> Result<bool, StoreError> {
        delegate_store!(self, record_file_audit(input))
    }

    pub async fn record_security_audit(
        &self,
        input: SecurityAuditInput<'_>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, record_security_audit(input))
    }

    pub async fn list_conn_audits(
        &self,
        target_peer_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<ConnectionAuditRecord>, StoreError> {
        delegate_store!(self, list_conn_audits(target_peer_id, limit))
    }

    pub async fn list_file_audits(
        &self,
        target_peer_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<FileAuditRecord>, StoreError> {
        delegate_store!(self, list_file_audits(target_peer_id, limit))
    }

    // -----------------------------------------------------------------------
    // Admin Control Plane
    // -----------------------------------------------------------------------

    pub async fn create_admin_refresh_token(
        &self,
        user_id: &str,
        expected_token_version: i64,
        token_hash: &str,
        created_ip: Option<&str>,
        expires_at: DateTime<Utc>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String), StoreError> {
        delegate_store!(
            self,
            create_admin_refresh_token(
                user_id,
                expected_token_version,
                token_hash,
                created_ip,
                expires_at,
                audit
            )
        )
    }

    pub async fn rotate_admin_refresh_token(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: DateTime<Utc>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            rotate_admin_refresh_token(old_token_hash, new_token_hash, created_ip, new_expires_at)
        )
    }

    pub async fn revoke_admin_refresh_family_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, revoke_admin_refresh_family_by_hash(token_hash))
    }

    pub async fn count_users(&self) -> Result<u64, StoreError> {
        delegate_store!(self, count_users())
    }

    pub async fn list_users_admin(
        &self,
        search: Option<&str>,
        current: u64,
        page_size: u64,
    ) -> Result<Page<User>, StoreError> {
        delegate_store!(self, list_users_admin(search, current, page_size))
    }

    pub async fn update_user_admin(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(self, update_user_admin(user_id, input, audit))
    }

    pub async fn delete_user_admin(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<String, StoreError> {
        delegate_store!(self, delete_user_admin(user_id, forbid_self_user_id, audit))
    }

    pub async fn list_owned_peer_ids(&self, user_id: &str) -> Result<HashSet<String>, StoreError> {
        delegate_store!(self, list_owned_peer_ids(user_id))
    }

    pub async fn list_owned_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        delegate_store!(self, list_owned_peer_bindings(user_id))
    }

    pub async fn list_all_peer_bindings(&self) -> Result<HashMap<String, PeerBinding>, StoreError> {
        delegate_store!(self, list_all_peer_bindings())
    }

    pub async fn get_device_identity_version(&self) -> Result<i64, StoreError> {
        delegate_store!(self, get_device_identity_version())
    }

    pub async fn device_summary_counts(
        &self,
        principal: &Principal,
    ) -> Result<DeviceSummaryCounts, StoreError> {
        delegate_store!(self, device_summary_counts(principal))
    }

    pub async fn list_devices_admin(
        &self,
        principal: &Principal,
        search: Option<&str>,
        status: Option<&str>,
        current: u64,
        page_size: u64,
    ) -> Result<Page<Device>, StoreError> {
        delegate_store!(
            self,
            list_devices_admin(principal, search, status, current, page_size)
        )
    }

    pub async fn update_device_admin(
        &self,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>), StoreError> {
        delegate_store!(self, update_device_admin(peer_id, input, audit))
    }

    pub async fn delete_device_admin(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        delegate_store!(self, delete_device_admin(peer_id, expected, audit))
    }

    pub async fn list_security_audits(
        &self,
        event_type: Option<&str>,
        limit: u64,
    ) -> Result<Vec<SecurityAuditRecord>, StoreError> {
        delegate_store!(self, list_security_audits(event_type, limit))
    }
}

impl PeerStore for Store {
    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
        match self {
            Self::Sqlite(s) => s.get_peer(peer_id).await,
            Self::Postgres(p) => p.get_peer(peer_id).await,
        }
    }

    async fn upsert_peer(&self, record: PeerRecord) -> Result<(), CoreError> {
        match self {
            Self::Sqlite(s) => s.upsert_peer(record).await,
            Self::Postgres(p) => p.upsert_peer(record).await,
        }
    }

    async fn register_peer_pk(&self, record: PeerRecord) -> Result<RegisterPkOutcome, CoreError> {
        match self {
            Self::Sqlite(s) => s.register_peer_pk(record).await,
            Self::Postgres(p) => p.register_peer_pk(record).await,
        }
    }

    async fn register_peer_pk_with_binding(
        &self,
        record: PeerRecord,
    ) -> Result<(RegisterPkOutcome, Option<PeerBinding>), CoreError> {
        match self {
            Self::Sqlite(s) => s.register_peer_pk_with_binding(record).await,
            Self::Postgres(p) => p.register_peer_pk_with_binding(record).await,
        }
    }
}
