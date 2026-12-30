use crate::error::StoreError;
use crate::models::{
    ActorAuthGuard, AddAbPeerInput, AddressBookPeer, AddressBookProfile, AddressBookTag,
    AdminSessionLiveness, AdmissionSnapshot, AdmissionTokenRecord, AuditExportFormat,
    AuditExportResult, AuditKind, AuditPage, AuditQueryFilter, AuthChallengeRecord,
    AuthenticatedClient, CanaryCheckStatus, ChangeOwnPasswordInput, ClientOidcQueryOutcome,
    CompleteForcedPasswordChangeInput, ConfirmTotpSetupInput, ConnAuditInput,
    ConnectionAuditRecord, CreateAdminRefreshInput, CreateAuthChallengeInput,
    CreateOidcAuthSessionInput, CreateOidcProviderInput, CreateTokenInput, CreateUserInput, Device,
    DeviceGroupAclRecord, DeviceGroupItem, DeviceGroupRecord, DeviceSummaryCounts,
    DisableTotpInput, ExpectedDeviceBinding, FileAuditInput, FileAuditRecord, ImportHbbsSummary,
    IssueWebClientSessionInput, IssuedWebClientSession, MfaVerifyOutcome, OidcAuthSessionRecord,
    OidcProviderRecord, OidcProviderRevocationResult, OidcProviderWithSecret, Page, PruneSummary,
    RefreshCookieLinkInfo, RegenerateTotpRecoveryCodesInput, RevokedRefreshFamilies,
    RotatedAdminSession, SecurityAuditInput, SecurityAuditRecord, SharedAbRuleRecord,
    SharedAbSummary, SysinfoTelemetry, UpdateAbPeerInput, UpdateDeviceAdminInput,
    UpdateOidcProviderInput, UpdateUserAdminInput, User, UserGroupMemberRecord, UserGroupRecord,
    UserIdentityRecord, VerifyMfaChallengeInput, WalCheckpointReport, WriteAuthGuard,
};
use crate::postgres::{PgLeaderLock, PgStore};
use crate::sqlite::SqliteStore;
use cinder_core::{
    CompletedSession, CoreError, CryptoEnvelope, DeviceAclPermission, DirtyPresence,
    PasswordPolicy, PeerBinding, PeerRecord, PeerStore, Principal, RegisterPkOutcome,
    VerifiedIdTokenClaims,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;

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

fn sqlite_path_from_url(trimmed: &str) -> &str {
    let without_scheme = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
        .unwrap_or(trimmed);
    without_scheme
        .split_once('?')
        .map_or(without_scheme, |(path, _)| path)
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
            let path_str = sqlite_path_from_url(trimmed);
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
            let path_str = sqlite_path_from_url(trimmed);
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

    pub async fn create_user_with_options(
        &self,
        input: CreateUserInput,
        must_change_password: bool,
        password_changed_at: Option<OffsetDateTime>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            create_user_with_options(input, must_change_password, password_changed_at, audit)
        )
    }

    pub async fn create_user_with_options_guarded(
        &self,
        input: CreateUserInput,
        must_change_password: bool,
        password_changed_at: Option<OffsetDateTime>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            create_user_with_options_guarded(
                input,
                must_change_password,
                password_changed_at,
                audit,
                actor_guard
            )
        )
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

    pub async fn update_sysinfo_telemetry_verified(
        &self,
        t: SysinfoTelemetry,
        hw_uuid: &[u8],
    ) -> Result<bool, StoreError> {
        delegate_store!(self, update_sysinfo_telemetry_verified(t, hw_uuid))
    }

    pub async fn update_heartbeat_telemetry(
        &self,
        peer_id: &str,
        http_last_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_heartbeat_telemetry(peer_id, http_last_ip))
    }

    pub async fn update_heartbeat_telemetry_verified(
        &self,
        peer_id: &str,
        hw_uuid: &[u8],
        http_last_ip: Option<&str>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            update_heartbeat_telemetry_verified(peer_id, hw_uuid, http_last_ip)
        )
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

    pub async fn get_or_create_personal_ab_guarded(
        &self,
        user: &User,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        delegate_store!(self, get_or_create_personal_ab_guarded(user, actor_guard))
    }

    pub async fn get_or_create_personal_ab_with_guard(
        &self,
        user: &User,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        delegate_store!(self, get_or_create_personal_ab_with_guard(user, guard))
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

    pub async fn add_ab_peer_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        input: AddAbPeerInput,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, add_ab_peer_guarded(user, ab_guid, input, guard))
    }

    pub async fn update_ab_peer(
        &self,
        user: &User,
        ab_guid: &str,
        input: UpdateAbPeerInput,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_ab_peer(user, ab_guid, input))
    }

    pub async fn update_ab_peer_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        input: UpdateAbPeerInput,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, update_ab_peer_guarded(user, ab_guid, input, guard))
    }

    pub async fn delete_ab_peers(
        &self,
        user: &User,
        ab_guid: &str,
        peer_ids: &[String],
    ) -> Result<(), StoreError> {
        delegate_store!(self, delete_ab_peers(user, ab_guid, peer_ids))
    }

    pub async fn delete_ab_peers_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        peer_ids: &[String],
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            delete_ab_peers_guarded(user, ab_guid, peer_ids, guard)
        )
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

    pub async fn add_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, add_ab_tag_guarded(user, ab_guid, name, color, guard))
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

    pub async fn rename_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: &str,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            rename_ab_tag_guarded(user, ab_guid, old_name, new_name, guard)
        )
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

    pub async fn update_ab_tag_color_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        name: &str,
        color: i64,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            update_ab_tag_color_guarded(user, ab_guid, name, color, guard)
        )
    }

    pub async fn delete_ab_tags(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
    ) -> Result<(), StoreError> {
        delegate_store!(self, delete_ab_tags(user, ab_guid, names))
    }

    pub async fn delete_ab_tags_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        names: &[String],
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(self, delete_ab_tags_guarded(user, ab_guid, names, guard))
    }

    // -----------------------------------------------------------------------
    // Audits
    // -----------------------------------------------------------------------

    pub async fn record_conn_audit(&self, input: ConnAuditInput) -> Result<bool, StoreError> {
        delegate_store!(self, record_conn_audit(input))
    }

    pub async fn record_conn_audit_with_mode(
        &self,
        input: ConnAuditInput,
        relay_mode: Option<&str>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, record_conn_audit_with_mode(input, relay_mode))
    }

    pub async fn record_conn_audit_with_context(
        &self,
        input: ConnAuditInput,
        relay_mode: Option<&str>,
        actor_user_id: Option<&str>,
        webclient_correlation_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            record_conn_audit_with_context(
                input,
                relay_mode,
                actor_user_id,
                webclient_correlation_id
            )
        )
    }

    pub async fn seal_stale_unclosed_client_audits(
        &self,
        online_peer_ids: &[String],
        active_relay_targets: &[String],
        seal_offline_hosts: bool,
    ) -> Result<u64, StoreError> {
        delegate_store!(
            self,
            seal_stale_unclosed_client_audits(
                online_peer_ids,
                active_relay_targets,
                seal_offline_hosts
            )
        )
    }

    pub async fn record_completed_relay_session(
        &self,
        session: &CompletedSession,
    ) -> Result<(), StoreError> {
        delegate_store!(self, record_completed_relay_session(session))
    }

    pub async fn record_completed_relay_sessions_batch(
        &self,
        sessions: &[CompletedSession],
    ) -> Result<(), StoreError> {
        delegate_store!(self, record_completed_relay_sessions_batch(sessions))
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

    pub async fn query_conn_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<ConnectionAuditRecord>, StoreError> {
        delegate_store!(self, query_conn_audits(filter))
    }

    pub async fn query_file_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<FileAuditRecord>, StoreError> {
        delegate_store!(self, query_file_audits(filter))
    }

    pub async fn query_security_audits(
        &self,
        filter: &AuditQueryFilter,
    ) -> Result<AuditPage<SecurityAuditRecord>, StoreError> {
        delegate_store!(self, query_security_audits(filter))
    }

    pub async fn export_audits_snapshot(
        &self,
        kind: AuditKind,
        filter: &AuditQueryFilter,
        format: AuditExportFormat,
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<AuditExportResult, StoreError> {
        delegate_store!(
            self,
            export_audits_snapshot(kind, filter, format, max_bytes, max_rows)
        )
    }

    pub async fn run_prune_cycle(
        &self,
        now: OffsetDateTime,
        batch_size: i64,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<PruneSummary, StoreError> {
        delegate_store!(self, run_prune_cycle(now, batch_size, cancel))
    }

    pub async fn run_prune_cycle_now(
        &self,
        batch_size: i64,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<PruneSummary, StoreError> {
        self.run_prune_cycle(OffsetDateTime::now_utc(), batch_size, cancel)
            .await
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
        expires_at: OffsetDateTime,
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

    pub async fn create_admin_refresh_session(
        &self,
        input: CreateAdminRefreshInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String), StoreError> {
        delegate_store!(self, create_admin_refresh_session(input, audit))
    }

    pub async fn create_admin_refresh_session_with_revocations(
        &self,
        input: CreateAdminRefreshInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(String, String, Option<RevokedRefreshFamilies>), StoreError> {
        delegate_store!(
            self,
            create_admin_refresh_session_with_revocations(input, audit)
        )
    }

    pub async fn rotate_admin_refresh_token(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            rotate_admin_refresh_token(old_token_hash, new_token_hash, created_ip, new_expires_at)
        )
    }

    pub async fn rotate_admin_refresh_session(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        new_expires_at: OffsetDateTime,
    ) -> Result<RotatedAdminSession, StoreError> {
        delegate_store!(
            self,
            rotate_admin_refresh_session(
                old_token_hash,
                new_token_hash,
                created_ip,
                new_expires_at
            )
        )
    }

    pub async fn rotate_admin_refresh_session_with_policy(
        &self,
        old_token_hash: &str,
        new_token_hash: &str,
        created_ip: Option<&str>,
        idle_timeout_secs: i64,
        max_session_secs: i64,
    ) -> Result<(RotatedAdminSession, OffsetDateTime), StoreError> {
        delegate_store!(
            self,
            rotate_admin_refresh_session_with_policy(
                old_token_hash,
                new_token_hash,
                created_ip,
                idle_timeout_secs,
                max_session_secs
            )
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

    pub async fn update_user_admin_guarded(
        &self,
        user_id: &str,
        input: UpdateUserAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            update_user_admin_guarded(user_id, input, audit, actor_guard)
        )
    }

    pub async fn delete_user_admin(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<String, StoreError> {
        delegate_store!(self, delete_user_admin(user_id, forbid_self_user_id, audit))
    }

    pub async fn delete_user_admin_guarded(
        &self,
        user_id: &str,
        forbid_self_user_id: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<String, StoreError> {
        delegate_store!(
            self,
            delete_user_admin_guarded(user_id, forbid_self_user_id, audit, actor_guard)
        )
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

    pub async fn resolve_visible_ab_aliases(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, String>, StoreError> {
        delegate_store!(self, resolve_visible_ab_aliases(principal, peer_ids))
    }

    pub async fn list_accessible_devices_by_peer_ids(
        &self,
        principal: &Principal,
        peer_ids: &[String],
    ) -> Result<HashMap<String, Device>, StoreError> {
        delegate_store!(
            self,
            list_accessible_devices_by_peer_ids(principal, peer_ids)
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

    pub async fn update_device_with_principal(
        &self,
        principal: Option<&Principal>,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>, Option<String>), StoreError> {
        delegate_store!(
            self,
            update_device_with_principal(principal, peer_id, input, audit)
        )
    }

    pub async fn update_device_with_principal_guarded(
        &self,
        principal: Option<&Principal>,
        actor_guard: Option<ActorAuthGuard<'_>>,
        peer_id: &str,
        input: UpdateDeviceAdminInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(Device, Option<String>, Option<String>), StoreError> {
        delegate_store!(
            self,
            update_device_with_principal_guarded(principal, actor_guard, peer_id, input, audit)
        )
    }

    pub async fn list_accessible_peer_bindings(
        &self,
        user_id: &str,
    ) -> Result<HashMap<String, PeerBinding>, StoreError> {
        delegate_store!(self, list_accessible_peer_bindings(user_id))
    }

    pub async fn delete_device_admin(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        delegate_store!(self, delete_device_admin(peer_id, expected, audit))
    }

    pub async fn delete_device_admin_guarded(
        &self,
        peer_id: &str,
        expected: ExpectedDeviceBinding,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<(bool, Option<String>), StoreError> {
        delegate_store!(
            self,
            delete_device_admin_guarded(peer_id, expected, audit, actor_guard)
        )
    }

    pub async fn list_security_audits(
        &self,
        event_type: Option<&str>,
        limit: u64,
    ) -> Result<Vec<SecurityAuditRecord>, StoreError> {
        delegate_store!(self, list_security_audits(event_type, limit))
    }

    // -----------------------------------------------------------------------
    // System Settings, Auth Challenges & Password Rotation (P2-2)
    // -----------------------------------------------------------------------

    pub async fn ensure_default_system_settings(&self) -> Result<(), StoreError> {
        delegate_store!(self, ensure_default_system_settings())
    }

    pub async fn get_system_setting(&self, key: &str) -> Result<Option<Value>, StoreError> {
        delegate_store!(self, get_system_setting(key))
    }

    pub async fn get_password_policy(&self) -> Result<PasswordPolicy, StoreError> {
        delegate_store!(self, get_password_policy())
    }

    pub async fn get_admission_policy(
        &self,
    ) -> Result<cinder_core::AdmissionPolicyConfig, StoreError> {
        delegate_store!(self, get_admission_policy())
    }

    pub async fn get_system_settings_whitelisted(
        &self,
        keys: &[&str],
    ) -> Result<HashMap<String, Value>, StoreError> {
        delegate_store!(self, get_system_settings_whitelisted(keys))
    }

    pub async fn update_system_settings_audited(
        &self,
        updates: &[(String, Value)],
        actor_user_id: Option<&str>,
        actor_username: Option<&str>,
        actor_ip: Option<&str>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            update_system_settings_audited(updates, actor_user_id, actor_username, actor_ip)
        )
    }

    pub async fn update_system_settings_audited_guarded(
        &self,
        updates: &[(String, Value)],
        actor_user_id: Option<&str>,
        actor_username: Option<&str>,
        actor_ip: Option<&str>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            update_system_settings_audited_guarded(
                updates,
                actor_user_id,
                actor_username,
                actor_ip,
                actor_guard
            )
        )
    }

    pub async fn create_auth_challenge(
        &self,
        input: CreateAuthChallengeInput,
    ) -> Result<AuthChallengeRecord, StoreError> {
        delegate_store!(self, create_auth_challenge(input))
    }

    pub async fn get_auth_challenge_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthChallengeRecord>, StoreError> {
        delegate_store!(self, get_auth_challenge_by_hash(token_hash))
    }

    pub async fn complete_forced_password_change(
        &self,
        input: CompleteForcedPasswordChangeInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        delegate_store!(self, complete_forced_password_change(input))
    }

    pub async fn change_own_password(
        &self,
        input: ChangeOwnPasswordInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        delegate_store!(self, change_own_password(input))
    }

    pub async fn reset_user_password_admin(
        &self,
        user_id: &str,
        new_password_hash: &str,
        must_change_password: bool,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            reset_user_password_admin(user_id, new_password_hash, must_change_password, audit)
        )
    }

    pub async fn reset_user_password_admin_guarded(
        &self,
        user_id: &str,
        new_password_hash: &str,
        must_change_password: bool,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            reset_user_password_admin_guarded(
                user_id,
                new_password_hash,
                must_change_password,
                audit,
                actor_guard
            )
        )
    }

    pub async fn check_admin_session_liveness(
        &self,
        user_id: &str,
        oidc_identity_id: Option<&str>,
        family_id: Option<&str>,
    ) -> Result<Option<AdminSessionLiveness>, StoreError> {
        delegate_store!(
            self,
            check_admin_session_liveness(user_id, oidc_identity_id, family_id)
        )
    }

    pub async fn load_admission_snapshot(
        &self,
        target_peer_id: &str,
        token_hash: Option<&str>,
        token_id: Option<&str>,
    ) -> Result<AdmissionSnapshot, StoreError> {
        delegate_store!(
            self,
            load_admission_snapshot(target_peer_id, token_hash, token_id)
        )
    }

    pub async fn lookup_client_token_for_admission(
        &self,
        token_hash: &str,
    ) -> Result<Option<AdmissionTokenRecord>, StoreError> {
        delegate_store!(self, lookup_client_token_for_admission(token_hash))
    }

    pub async fn revalidate_client_token_by_id(
        &self,
        token_id: &str,
    ) -> Result<Option<AdmissionTokenRecord>, StoreError> {
        delegate_store!(self, revalidate_client_token_by_id(token_id))
    }

    pub async fn user_has_device_acl_access(
        &self,
        user_id: &str,
        device_group_id: &str,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, user_has_device_acl_access(user_id, device_group_id))
    }

    pub async fn revoke_token_by_hash_returning(
        &self,
        token_hash: &str,
    ) -> Result<Option<(String, String)>, StoreError> {
        delegate_store!(self, revoke_token_by_hash_returning(token_hash))
    }

    pub async fn issue_webclient_session_guarded(
        &self,
        guard: &ActorAuthGuard<'_>,
        input: IssueWebClientSessionInput,
    ) -> Result<IssuedWebClientSession, StoreError> {
        delegate_store!(self, issue_webclient_session_guarded(guard, input))
    }

    pub async fn get_webclient_saved_password(
        &self,
        user_id: &str,
        peer_id: &str,
    ) -> Result<Option<String>, StoreError> {
        delegate_store!(self, get_webclient_saved_password(user_id, peer_id))
    }

    pub async fn upsert_webclient_saved_password_guarded(
        &self,
        guard: &ActorAuthGuard<'_>,
        peer_id: &str,
        password_plain: &str,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            upsert_webclient_saved_password_guarded(guard, peer_id, password_plain)
        )
    }

    pub async fn delete_webclient_saved_password_guarded(
        &self,
        guard: &ActorAuthGuard<'_>,
        peer_id: &str,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_webclient_saved_password_guarded(guard, peer_id)
        )
    }

    pub async fn revoke_admin_refresh_family_by_hash_with_info(
        &self,
        token_hash: &str,
    ) -> Result<Option<(String, Vec<String>)>, StoreError> {
        delegate_store!(
            self,
            revoke_admin_refresh_family_by_hash_with_info(token_hash)
        )
    }

    // -----------------------------------------------------------------------
    // User Groups, Device Groups & Device ACLs (P2-4)
    // -----------------------------------------------------------------------

    pub async fn list_user_groups(&self) -> Result<Vec<UserGroupRecord>, StoreError> {
        delegate_store!(self, list_user_groups())
    }

    pub async fn create_user_group(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        delegate_store!(self, create_user_group(name, note, audit))
    }

    pub async fn create_user_group_guarded(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        delegate_store!(
            self,
            create_user_group_guarded(name, note, audit, actor_guard)
        )
    }

    pub async fn update_user_group(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        delegate_store!(self, update_user_group(group_id, name, note, audit))
    }

    pub async fn update_user_group_guarded(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<UserGroupRecord, StoreError> {
        delegate_store!(
            self,
            update_user_group_guarded(group_id, name, note, audit, actor_guard)
        )
    }

    pub async fn delete_user_group(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, delete_user_group(group_id, audit))
    }

    pub async fn delete_user_group_guarded(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_user_group_guarded(group_id, audit, actor_guard)
        )
    }

    pub async fn list_user_group_members(
        &self,
        group_id: &str,
    ) -> Result<Vec<UserGroupMemberRecord>, StoreError> {
        delegate_store!(self, list_user_group_members(group_id))
    }

    pub async fn add_user_group_member(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, add_user_group_member(group_id, user_id, audit))
    }

    pub async fn add_user_group_member_guarded(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            add_user_group_member_guarded(group_id, user_id, audit, actor_guard)
        )
    }

    pub async fn remove_user_group_member(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, remove_user_group_member(group_id, user_id, audit))
    }

    pub async fn remove_user_group_member_guarded(
        &self,
        group_id: &str,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            remove_user_group_member_guarded(group_id, user_id, audit, actor_guard)
        )
    }

    pub async fn list_device_groups(&self) -> Result<Vec<DeviceGroupRecord>, StoreError> {
        delegate_store!(self, list_device_groups())
    }

    pub async fn create_device_group(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        delegate_store!(self, create_device_group(name, note, audit))
    }

    pub async fn create_device_group_guarded(
        &self,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        delegate_store!(
            self,
            create_device_group_guarded(name, note, audit, actor_guard)
        )
    }

    pub async fn update_device_group(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        delegate_store!(self, update_device_group(group_id, name, note, audit))
    }

    pub async fn update_device_group_guarded(
        &self,
        group_id: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<DeviceGroupRecord, StoreError> {
        delegate_store!(
            self,
            update_device_group_guarded(group_id, name, note, audit, actor_guard)
        )
    }

    pub async fn delete_device_group(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, delete_device_group(group_id, audit))
    }

    pub async fn delete_device_group_guarded(
        &self,
        group_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_device_group_guarded(group_id, audit, actor_guard)
        )
    }

    pub async fn list_device_group_acls(
        &self,
        group_id: &str,
    ) -> Result<Vec<DeviceGroupAclRecord>, StoreError> {
        delegate_store!(self, list_device_group_acls(group_id))
    }

    pub async fn upsert_device_group_acl(
        &self,
        group_id: &str,
        principal_type: &str,
        principal_id: &str,
        permission: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<DeviceGroupAclRecord, StoreError> {
        delegate_store!(
            self,
            upsert_device_group_acl(group_id, principal_type, principal_id, permission, audit)
        )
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
        delegate_store!(
            self,
            upsert_device_group_acl_guarded(
                group_id,
                principal_type,
                principal_id,
                permission,
                audit,
                actor_guard
            )
        )
    }

    pub async fn delete_device_group_acl(
        &self,
        group_id: &str,
        acl_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, delete_device_group_acl(group_id, acl_id, audit))
    }

    pub async fn delete_device_group_acl_guarded(
        &self,
        group_id: &str,
        acl_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_device_group_acl_guarded(group_id, acl_id, audit, actor_guard)
        )
    }

    pub async fn get_effective_device_permission(
        &self,
        user_id: &str,
        owner_user_id: Option<&str>,
        device_group_id: Option<&str>,
    ) -> Result<DeviceAclPermission, StoreError> {
        delegate_store!(
            self,
            get_effective_device_permission(user_id, owner_user_id, device_group_id)
        )
    }

    // -----------------------------------------------------------------------
    // Shared Address Book Admin CRUD, Rules & Tag Update (P2-4)
    // -----------------------------------------------------------------------

    pub async fn list_shared_abs_admin(
        &self,
        user: &User,
    ) -> Result<Vec<SharedAbSummary>, StoreError> {
        delegate_store!(self, list_shared_abs_admin(user))
    }

    pub async fn get_shared_ab_summary(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<SharedAbSummary, StoreError> {
        delegate_store!(self, get_shared_ab_summary(user, ab_guid))
    }

    pub async fn create_shared_ab(
        &self,
        user: &User,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        delegate_store!(self, create_shared_ab(user, name, note, audit))
    }

    pub async fn create_shared_ab_guarded(
        &self,
        user: &User,
        name: &str,
        note: Option<&str>,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        delegate_store!(
            self,
            create_shared_ab_guarded(user, name, note, audit, actor_guard)
        )
    }

    pub async fn update_shared_ab_meta(
        &self,
        user: &User,
        ab_guid: &str,
        name: Option<&str>,
        note: Option<Option<&str>>,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<SharedAbSummary, StoreError> {
        delegate_store!(
            self,
            update_shared_ab_meta(user, ab_guid, name, note, audit)
        )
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
        delegate_store!(
            self,
            update_shared_ab_meta_guarded(user, ab_guid, name, note, audit, actor_guard)
        )
    }

    pub async fn delete_shared_ab(
        &self,
        user: &User,
        ab_guid: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, delete_shared_ab(user, ab_guid, audit))
    }

    pub async fn delete_shared_ab_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_shared_ab_guarded(user, ab_guid, audit, actor_guard)
        )
    }

    pub async fn list_shared_ab_rules(
        &self,
        user: &User,
        ab_guid: &str,
    ) -> Result<Vec<SharedAbRuleRecord>, StoreError> {
        delegate_store!(self, list_shared_ab_rules(user, ab_guid))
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
        delegate_store!(
            self,
            upsert_shared_ab_rule(user, ab_guid, principal_type, principal_id, rule, audit)
        )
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
        delegate_store!(
            self,
            upsert_shared_ab_rule_guarded(
                user,
                ab_guid,
                principal_type,
                principal_id,
                rule,
                audit,
                actor_guard
            )
        )
    }

    pub async fn delete_shared_ab_rule(
        &self,
        user: &User,
        ab_guid: &str,
        rule_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, delete_shared_ab_rule(user, ab_guid, rule_id, audit))
    }

    pub async fn delete_shared_ab_rule_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        rule_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<crate::models::ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            delete_shared_ab_rule_guarded(user, ab_guid, rule_id, audit, actor_guard)
        )
    }

    pub async fn update_ab_tag(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: Option<&str>,
        color: Option<i64>,
    ) -> Result<AddressBookTag, StoreError> {
        delegate_store!(
            self,
            update_ab_tag(user, ab_guid, old_name, new_name, color)
        )
    }

    pub async fn update_ab_tag_guarded(
        &self,
        user: &User,
        ab_guid: &str,
        old_name: &str,
        new_name: Option<&str>,
        color: Option<i64>,
        guard: Option<WriteAuthGuard<'_>>,
    ) -> Result<AddressBookTag, StoreError> {
        delegate_store!(
            self,
            update_ab_tag_guarded(user, ab_guid, old_name, new_name, color, guard)
        )
    }

    // -----------------------------------------------------------------------
    // TOTP 2FA (P2-5)
    // -----------------------------------------------------------------------

    pub async fn begin_totp_setup(
        &self,
        user_id: &str,
        expected_token_version: i64,
        setup_id: &str,
        secret_base32: &str,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            begin_totp_setup(
                user_id,
                expected_token_version,
                setup_id,
                secret_base32,
                expires_at
            )
        )
    }

    pub async fn begin_totp_setup_guarded(
        &self,
        user_id: &str,
        expected_token_version: i64,
        setup_id: &str,
        secret_base32: &str,
        expires_at: OffsetDateTime,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<(), StoreError> {
        delegate_store!(
            self,
            begin_totp_setup_guarded(
                user_id,
                expected_token_version,
                setup_id,
                secret_base32,
                expires_at,
                actor_guard
            )
        )
    }

    pub async fn confirm_totp_setup(
        &self,
        input: ConfirmTotpSetupInput,
    ) -> Result<(RotatedAdminSession, Vec<String>), StoreError> {
        delegate_store!(self, confirm_totp_setup(input))
    }

    pub async fn disable_totp(
        &self,
        input: DisableTotpInput,
    ) -> Result<RotatedAdminSession, StoreError> {
        delegate_store!(self, disable_totp(input))
    }

    pub async fn regenerate_totp_recovery_codes(
        &self,
        input: RegenerateTotpRecoveryCodesInput,
    ) -> Result<Vec<String>, StoreError> {
        delegate_store!(self, regenerate_totp_recovery_codes(input))
    }

    pub async fn reset_user_totp_admin(
        &self,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(self, reset_user_totp_admin(user_id, audit))
    }

    pub async fn reset_user_totp_admin_guarded(
        &self,
        user_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            reset_user_totp_admin_guarded(user_id, audit, actor_guard)
        )
    }

    pub async fn verify_mfa_challenge(
        &self,
        input: VerifyMfaChallengeInput,
    ) -> Result<MfaVerifyOutcome, StoreError> {
        delegate_store!(self, verify_mfa_challenge(input))
    }

    pub async fn migrate_legacy_recovery_codes(&self) -> Result<u64, StoreError> {
        delegate_store!(self, migrate_legacy_recovery_codes())
    }

    // -----------------------------------------------------------------------
    // OIDC Providers, Identities & Sessions (P2-5)
    // -----------------------------------------------------------------------

    pub async fn list_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        delegate_store!(self, list_oidc_providers())
    }

    pub async fn list_enabled_oidc_providers(&self) -> Result<Vec<OidcProviderRecord>, StoreError> {
        delegate_store!(self, list_enabled_oidc_providers())
    }

    pub async fn get_oidc_provider_with_secret(
        &self,
        provider_id: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        delegate_store!(self, get_oidc_provider_with_secret(provider_id))
    }

    pub async fn get_enabled_oidc_provider_by_name(
        &self,
        name: &str,
    ) -> Result<Option<OidcProviderWithSecret>, StoreError> {
        delegate_store!(self, get_enabled_oidc_provider_by_name(name))
    }

    pub async fn create_oidc_provider(
        &self,
        input: CreateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<OidcProviderRecord, StoreError> {
        delegate_store!(self, create_oidc_provider(input, audit))
    }

    pub async fn create_oidc_provider_guarded(
        &self,
        input: CreateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<OidcProviderRecord, StoreError> {
        delegate_store!(
            self,
            create_oidc_provider_guarded(input, audit, actor_guard)
        )
    }

    pub async fn update_oidc_provider(
        &self,
        provider_id: &str,
        input: UpdateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(OidcProviderRecord, OidcProviderRevocationResult), StoreError> {
        delegate_store!(self, update_oidc_provider(provider_id, input, audit))
    }

    pub async fn update_oidc_provider_guarded(
        &self,
        provider_id: &str,
        input: UpdateOidcProviderInput,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<(OidcProviderRecord, OidcProviderRevocationResult), StoreError> {
        delegate_store!(
            self,
            update_oidc_provider_guarded(provider_id, input, audit, actor_guard)
        )
    }

    pub async fn delete_oidc_provider(
        &self,
        provider_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<(bool, OidcProviderRevocationResult), StoreError> {
        delegate_store!(self, delete_oidc_provider(provider_id, audit))
    }

    pub async fn delete_oidc_provider_guarded(
        &self,
        provider_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<(bool, OidcProviderRevocationResult), StoreError> {
        delegate_store!(
            self,
            delete_oidc_provider_guarded(provider_id, audit, actor_guard)
        )
    }

    pub async fn list_user_identities(
        &self,
        user_id: &str,
    ) -> Result<Vec<UserIdentityRecord>, StoreError> {
        delegate_store!(self, list_user_identities(user_id))
    }

    pub async fn unlink_user_identity(
        &self,
        user_id: &str,
        identity_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(self, unlink_user_identity(user_id, identity_id, audit))
    }

    pub async fn unlink_user_identity_guarded(
        &self,
        user_id: &str,
        identity_id: &str,
        audit: Option<SecurityAuditInput<'_>>,
        actor_guard: Option<ActorAuthGuard<'_>>,
    ) -> Result<bool, StoreError> {
        delegate_store!(
            self,
            unlink_user_identity_guarded(user_id, identity_id, audit, actor_guard)
        )
    }

    pub async fn verify_refresh_cookie_for_link(
        &self,
        refresh_token_hash: &str,
        expected_user_id: &str,
        expected_family_id: Option<&str>,
    ) -> Result<Option<RefreshCookieLinkInfo>, StoreError> {
        delegate_store!(
            self,
            verify_refresh_cookie_for_link(
                refresh_token_hash,
                expected_user_id,
                expected_family_id
            )
        )
    }

    pub async fn create_oidc_auth_session(
        &self,
        input: CreateOidcAuthSessionInput,
    ) -> Result<(), StoreError> {
        delegate_store!(self, create_oidc_auth_session(input))
    }

    pub async fn get_pending_oidc_session_by_state(
        &self,
        state: &str,
        allowed_purposes: &[&str],
    ) -> Result<Option<OidcAuthSessionRecord>, StoreError> {
        delegate_store!(
            self,
            get_pending_oidc_session_by_state(state, allowed_purposes)
        )
    }

    pub async fn fail_oidc_session(&self, code_hash: &str, reason: &str) -> Result<(), StoreError> {
        delegate_store!(self, fail_oidc_session(code_hash, reason))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_web_oidc_login(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        new_refresh_token_hash: &str,
        new_refresh_expires_at: OffsetDateTime,
        prev_refresh_token_hash: Option<&str>,
        actor_ip: Option<&str>,
    ) -> Result<RotatedAdminSession, StoreError> {
        delegate_store!(
            self,
            complete_web_oidc_login(
                code_hash,
                provider_id,
                claims,
                new_refresh_token_hash,
                new_refresh_expires_at,
                prev_refresh_token_hash,
                actor_ip
            )
        )
    }

    pub async fn authorize_client_oidc_session(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        actor_ip: Option<&str>,
    ) -> Result<User, StoreError> {
        delegate_store!(
            self,
            authorize_client_oidc_session(code_hash, provider_id, claims, actor_ip)
        )
    }

    pub async fn query_client_oidc_session(
        &self,
        code_hash: &str,
        peer_id: Option<&str>,
        device_uuid: Option<&[u8]>,
        new_client_token_hash: &str,
        token_expires_at: OffsetDateTime,
        actor_ip: Option<&str>,
    ) -> Result<ClientOidcQueryOutcome, StoreError> {
        delegate_store!(
            self,
            query_client_oidc_session(
                code_hash,
                peer_id,
                device_uuid,
                new_client_token_hash,
                token_expires_at,
                actor_ip
            )
        )
    }

    pub async fn complete_oidc_account_link(
        &self,
        code_hash: &str,
        provider_id: &str,
        claims: &VerifiedIdTokenClaims,
        received_refresh_token_hash: &str,
        actor_ip: Option<&str>,
    ) -> Result<UserIdentityRecord, StoreError> {
        delegate_store!(
            self,
            complete_oidc_account_link(
                code_hash,
                provider_id,
                claims,
                received_refresh_token_hash,
                actor_ip
            )
        )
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
