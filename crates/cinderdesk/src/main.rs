#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod doctor;

use cinder_api::{ApiServer, ApiState, MetricsServer, install_prometheus_recorder};
use cinder_core::{
    ApiConfig, MasterKey, MetricsConfig, RelayConfig, RuntimeHub, ServerKeys, ServerSetupInfo,
    SignalConfig, hash_password, validate_long_term_password, validate_public_web_url,
    validate_temporary_password,
};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use cinder_store::{CreateUserInput, PgLockMonitorOutcome, SecurityAuditInput, Store};
use clap::{Args, Parser, Subcommand};
use doctor::{DoctorConfig, run_doctor};
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const PRESENCE_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const PRUNER_STARTUP_GRACE: Duration = Duration::from_secs(15 * 60);
const PRUNER_INTERVAL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Parser)]
#[command(
    name = "cinderdesk",
    version,
    about = "Pure-Rust single-binary RustDesk server (hbbs + hbbr) and control plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct StorageArgs {
    /// Directory containing id_ed25519, master.key, and default cinderdesk.sqlite3
    #[arg(long, env = "CINDER_DATA_DIR", default_value = ".")]
    data_dir: PathBuf,

    /// Database connection URL (`postgres://...`, `sqlite://...`, or SQLite path; overrides --db-path)
    #[arg(long, env = "CINDER_DATABASE_URL")]
    database_url: Option<String>,

    /// Explicit SQLite database file path (defaults to <data-dir>/cinderdesk.sqlite3)
    #[arg(long, env = "CINDER_DB_PATH")]
    db_path: Option<PathBuf>,

    /// 32-byte hex/base64 master encryption key (if omitted, reads/generates <data-dir>/master.key)
    #[arg(long, env = "CINDER_MASTER_KEY")]
    master_key: Option<String>,
}

impl StorageArgs {
    fn resolved_database_url(&self) -> String {
        if let Some(url) = self
            .database_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return url.to_owned();
        }
        let path = self
            .db_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("cinderdesk.sqlite3"));
        path.to_string_lossy().into_owned()
    }

    fn is_postgres(&self) -> bool {
        let url = self.resolved_database_url();
        url.starts_with("postgres://") || url.starts_with("postgresql://")
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start embedded hbbs (:21115, :21116), hbbr (:21117), HTTP API (:21114), and internal /metrics (:9090)
    Serve {
        #[command(flatten)]
        storage: StorageArgs,

        /// Bind IP address for signaling and relay listeners
        #[arg(long, env = "CINDER_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        bind_ip: IpAddr,

        /// Bind IP address for the HTTP API server (defaults to 127.0.0.1 for TLS reverse-proxy safety)
        #[arg(long, env = "CINDER_API_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        api_bind_ip: IpAddr,

        /// HTTP Client & Control Plane API port
        #[arg(long, env = "CINDER_API_PORT", default_value_t = 21114)]
        api_port: u16,

        /// Comma-separated reverse-proxy IPs or CIDRs trusted to supply X-Forwarded-For / X-Real-IP / X-Forwarded-Proto
        #[arg(
            long,
            env = "CINDER_TRUSTED_PROXIES",
            default_value = "127.0.0.1,::1",
            value_delimiter = ','
        )]
        trusted_proxies: Vec<String>,

        /// Allow non-Secure admin refresh cookies over plain HTTP (LAN/dev only; never use on public internet)
        #[arg(long, env = "CINDER_ALLOW_INSECURE_COOKIES", default_value_t = false)]
        allow_insecure_cookies: bool,

        /// Bind IP address for the internal Prometheus /metrics server (defaults to 127.0.0.1)
        #[arg(long, env = "CINDER_METRICS_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        metrics_bind_ip: IpAddr,

        /// Internal Prometheus /metrics port
        #[arg(long, env = "CINDER_METRICS_PORT", default_value_t = 9090)]
        metrics_port: u16,

        /// Optional bearer token required on internal GET /metrics
        #[arg(long, env = "CINDER_METRICS_TOKEN")]
        metrics_token: Option<String>,

        /// Disable internal Prometheus /metrics listener
        #[arg(long, env = "CINDER_DISABLE_METRICS", default_value_t = false)]
        disable_metrics: bool,

        /// NAT test & online query TCP port
        #[arg(long, env = "CINDER_NAT_PORT", default_value_t = 21115)]
        nat_port: u16,

        /// Rendezvous TCP/UDP signaling port
        #[arg(long, env = "CINDER_RENDEZVOUS_PORT", default_value_t = 21116)]
        rendezvous_port: u16,

        /// Encrypted relay TCP port
        #[arg(long, env = "CINDER_RELAY_PORT", default_value_t = 21117)]
        relay_port: u16,

        /// Public hostname/IP advertised to clients for relay connections (e.g. rd.example.com)
        #[arg(long, env = "CINDER_PUBLIC_HOST")]
        public_host: Option<String>,

        /// Optional external Web Console base URL (e.g. https://rd.example.com) used for forced-password-change hints and OIDC callbacks
        #[arg(long, env = "CINDER_PUBLIC_WEB_URL")]
        public_web_url: Option<String>,

        /// Comma-separated exact OIDC IdP hostnames permitted to resolve to private/loopback IPs (for internal corporate IdPs)
        #[arg(long, env = "CINDER_OIDC_ALLOW_PRIVATE_HOSTS", value_delimiter = ',')]
        oidc_allow_private_hosts: Vec<String>,

        /// Comma-separated relay servers advertised to clients (overrides --public-host)
        #[arg(long, env = "CINDER_RELAY_SERVERS", value_delimiter = ',')]
        relay_servers: Vec<String>,

        /// Force all connections through relay
        #[arg(long, env = "CINDER_ALWAYS_USE_RELAY", default_value_t = false)]
        always_use_relay: bool,

        /// Built-in STUN / WebRTC ICE mode: `builtin` (default, serves RFC 5389 STUN on :21116/udp), `disabled`, or `custom`
        #[arg(long, env = "CINDER_STUN_MODE", default_value = "builtin")]
        stun_mode: cinder_core::StunMode,

        /// Comma-separated custom STUN/TURN URLs (required when --stun-mode=custom; optional add-on in builtin mode)
        #[arg(long, env = "CINDER_ICE_SERVERS", value_delimiter = ',')]
        ice_servers: Vec<String>,

        /// Relay ticket arrival grace window in milliseconds
        #[arg(long, env = "CINDER_RELAY_ARRIVAL_GRACE_MS", default_value_t = 500)]
        relay_arrival_grace_ms: u64,

        /// Optional initial admin username for headless idempotent bootstrap
        #[arg(long, env = "CINDER_BOOTSTRAP_ADMIN_USER")]
        bootstrap_admin_user: Option<String>,

        /// Optional initial admin password for headless idempotent bootstrap
        #[arg(long, env = "CINDER_BOOTSTRAP_ADMIN_PASSWORD")]
        bootstrap_admin_password: Option<String>,
    },

    /// Run database schema migrations and exit
    Migrate {
        #[command(flatten)]
        storage: StorageArgs,
    },

    /// Convert any remaining legacy AEAD TOTP recovery codes into salted one-way Argon2id hashes
    MigrateRecoveryCodes {
        #[command(flatten)]
        storage: StorageArgs,
    },

    /// Manage local user accounts
    User {
        #[command(subcommand)]
        action: UserCommand,
    },

    /// Idempotently import peers from an upstream rustdesk-server db_v2.sqlite3
    ImportHbbs {
        /// Path to upstream hbbs db_v2.sqlite3 file
        source: PathBuf,

        #[command(flatten)]
        storage: StorageArgs,

        /// Overwrite existing device public keys if a peer_id has a conflicting pk
        #[arg(long, default_value_t = false)]
        overwrite_pk: bool,
    },

    /// Generate or inspect libsodium-format id_ed25519 / id_ed25519.pub keypair
    Keygen {
        /// Directory where id_ed25519 and id_ed25519.pub are stored
        #[arg(long, env = "CINDER_DATA_DIR", default_value = ".")]
        data_dir: PathBuf,
    },

    /// Validate config, key permissions, DB connectivity, PG leader lock, and bind ports
    Doctor {
        #[command(flatten)]
        storage: StorageArgs,

        #[arg(long, env = "CINDER_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        bind_ip: IpAddr,

        #[arg(long, env = "CINDER_API_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        api_bind_ip: IpAddr,

        #[arg(long, env = "CINDER_API_PORT", default_value_t = 21114)]
        api_port: u16,

        #[arg(long, env = "CINDER_NAT_PORT", default_value_t = 21115)]
        nat_port: u16,

        #[arg(long, env = "CINDER_RENDEZVOUS_PORT", default_value_t = 21116)]
        rendezvous_port: u16,

        #[arg(long, env = "CINDER_RELAY_PORT", default_value_t = 21117)]
        relay_port: u16,

        #[arg(long, env = "CINDER_METRICS_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        metrics_bind_ip: IpAddr,

        #[arg(long, env = "CINDER_METRICS_PORT", default_value_t = 9090)]
        metrics_port: u16,

        #[arg(long, env = "CINDER_DISABLE_METRICS", default_value_t = false)]
        disable_metrics: bool,

        #[arg(long, env = "CINDER_ALLOW_INSECURE_COOKIES", default_value_t = false)]
        allow_insecure_cookies: bool,

        #[arg(long, env = "CINDER_PUBLIC_HOST")]
        public_host: Option<String>,

        #[arg(long, env = "CINDER_STUN_MODE", default_value = "builtin")]
        stun_mode: cinder_core::StunMode,

        #[arg(long, env = "CINDER_ICE_SERVERS", value_delimiter = ',')]
        ice_servers: Vec<String>,

        /// Skip binding port availability probes (useful when checking an already-running node)
        #[arg(long, default_value_t = false)]
        skip_port_checks: bool,

        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum UserCommand {
    /// Create a new local user account
    Create {
        #[command(flatten)]
        storage: StorageArgs,

        #[arg(long)]
        username: String,

        /// Password (prefer --password-stdin or interactive hidden prompt to avoid shell history)
        #[arg(long)]
        password: Option<String>,

        /// Read password from stdin (first line, trailing CR/LF trimmed)
        #[arg(long, default_value_t = false)]
        password_stdin: bool,

        /// Require user to change password on first login (uses temporary initial password rules)
        #[arg(long, default_value_t = false)]
        must_change_password: bool,

        /// User role: admin, operator, or user
        #[arg(long, default_value = "user")]
        role: String,

        #[arg(long)]
        email: Option<String>,

        #[arg(long)]
        display_name: Option<String>,
    },

    /// Reset/set a local user's password (revokes all existing sessions and tokens)
    SetPassword {
        #[command(flatten)]
        storage: StorageArgs,

        #[arg(long)]
        username: String,

        /// New password (prefer --password-stdin or interactive hidden prompt)
        #[arg(long)]
        password: Option<String>,

        /// Read password from stdin (first line, trailing CR/LF trimmed)
        #[arg(long, default_value_t = false)]
        password_stdin: bool,

        /// Require user to change password on next login (uses temporary initial password rules)
        #[arg(long, default_value_t = false)]
        must_change_password: bool,
    },

    /// Reset (disable) a user's TOTP 2FA and revoke all active sessions and MFA challenges
    #[command(name = "reset-2fa")]
    Reset2fa {
        #[command(flatten)]
        storage: StorageArgs,

        #[arg(long)]
        username: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "cinderdesk exited with error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn open_and_migrate_store(
    storage: &StorageArgs,
) -> Result<(Store, MasterKey), Box<dyn std::error::Error>> {
    let db_url = storage.resolved_database_url();
    let master_key_env = storage
        .master_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let master_file = storage.data_dir.join("master.key");

    // F06: Refuse to silently generate a fresh master key if an existing DB already exists.
    // For SQLite check file size (stripping `?mode=rwc` query suffixes); for PostgreSQL, when no
    // key is supplied and `master.key` does not exist yet, run a read-only canary probe first.
    let existing_db_has_state = if storage.is_postgres() {
        if master_key_env.is_none() && !master_file.is_file() {
            match Store::verify_master_key_canary_readonly(&db_url, None).await {
                Ok(cinder_store::CanaryCheckStatus::Uninitialized) => false,
                Ok(cinder_store::CanaryCheckStatus::MissingMasterKey)
                | Ok(cinder_store::CanaryCheckStatus::Mismatch(_)) => true,
                Ok(cinder_store::CanaryCheckStatus::Verified) => false,
                Err(err) => {
                    return Err(format!(
                        "failed to probe PostgreSQL master-key canary before auto-generating master.key: {err}"
                    )
                    .into());
                }
            }
        } else {
            false
        }
    } else {
        let stripped = db_url
            .strip_prefix("sqlite://")
            .or_else(|| db_url.strip_prefix("sqlite:"))
            .unwrap_or(&db_url);
        let p = stripped.split_once('?').map_or(stripped, |(path, _)| path);
        std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
    };

    let (master_key, generated) = MasterKey::load_or_generate_checked(
        master_key_env,
        &storage.data_dir,
        !existing_db_has_state,
    )?;
    if generated {
        let key_path = storage.data_dir.join("master.key");
        warn!(
            path = %key_path.display(),
            "generated new CinderDesk master encryption key (0600) — back up this file or set CINDER_MASTER_KEY; losing it makes encrypted DB columns unrecoverable"
        );
    }

    let envelope = master_key.db_envelope()?;
    let store = Store::connect(&db_url, envelope).await?;
    store.migrate().await?;
    store.verify_or_init_master_key_canary().await?;
    info!(
        engine = store.engine_name(),
        "storage backend initialized and master key verified"
    );
    Ok((store, master_key))
}

async fn flush_completed_sessions(hub: &RuntimeHub, store: &Store) -> Result<usize, String> {
    let pending = hub.pending_completed_sessions();
    if pending.is_empty() {
        return Ok(0);
    }
    const SESSION_FLUSH_CHUNK: usize = 500;
    let mut persisted = 0usize;
    let mut first_err: Option<String> = None;
    for chunk in pending.chunks(SESSION_FLUSH_CHUNK) {
        match store.record_completed_relay_sessions_batch(chunk).await {
            Ok(()) => {
                let acked_ids: std::collections::HashSet<cinder_core::SessionId> =
                    chunk.iter().map(|s| s.session_id).collect();
                hub.ack_completed_sessions_batch(&acked_ids);
                persisted += chunk.len();
            }
            Err(err) => {
                warn!(
                    error = %err,
                    chunk_len = chunk.len(),
                    "failed to persist completed relay session audit batch (retaining in queue for retry)"
                );
                first_err = Some(err.to_string());
                break;
            }
        }
    }
    if persisted > 0 {
        info!(
            total = pending.len(),
            persisted, "persisted completed relay session audits"
        );
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(persisted),
    }
}

/// Formats a `host:port` endpoint string, bracketing bare IPv6 literals (M2-12).
struct LiveWsTransportBridge<P: cinder_core::PeerStore, A: cinder_core::AdmissionHook> {
    signal_state: Arc<cinder_signal::SignalState<P, A>>,
    relay_state: Arc<cinder_relay::RelayState>,
}

impl<P: cinder_core::PeerStore, A: cinder_core::AdmissionHook> cinder_core::WsTransportBridge
    for LiveWsTransportBridge<P, A>
{
    fn handle_ws_signal<'a>(
        &'a self,
        stream: Box<dyn cinder_core::WsBoxedStream>,
        ctx: cinder_core::WsSignalSessionContext,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let signal_state = Arc::clone(&self.signal_state);
        Box::pin(async move {
            cinder_signal::handle_ws_signal_stream(signal_state, stream, ctx, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }

    fn handle_ws_relay<'a>(
        &'a self,
        stream: Box<dyn cinder_core::WsBoxedStream>,
        ctx: cinder_core::WsRelaySessionContext,
        frame_limit: cinder_core::WsFrameLimitSwitch,
        shutdown: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), cinder_core::CoreError>> + Send + 'a>,
    > {
        let relay_state = Arc::clone(&self.relay_state);
        Box::pin(async move {
            relay_state
                .handle_ws_stream(stream, ctx, frame_limit, shutdown)
                .await
                .map_err(|e| cinder_core::CoreError::KeyIo(std::io::Error::other(e.to_string())))
        })
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        format!("{trimmed}:{port}")
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Normalizes `--public-host` / `CINDER_PUBLIC_HOST` and `--relay-servers` / `CINDER_RELAY_SERVERS`
/// so explicit empty strings (e.g. Compose `${CINDER_PUBLIC_HOST:-}`) never synthesize `:21117` (N12),
/// and falls back to the host component of `CINDER_PUBLIC_WEB_URL` when both are unset (R2-P0-01).
fn resolve_public_host_and_relays_with_web_url(
    public_host: Option<String>,
    relay_servers: Vec<String>,
    relay_port: u16,
    public_web_url: Option<&str>,
) -> (Option<String>, Vec<String>) {
    let normalized_public_host = public_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            public_web_url
                .and_then(|u| url::Url::parse(u).ok())
                .and_then(|parsed| parsed.host_str().map(ToOwned::to_owned))
        });
    let normalized_relays: Vec<String> = relay_servers
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let effective_relays = if !normalized_relays.is_empty() {
        normalized_relays
    } else if let Some(ref host) = normalized_public_host {
        vec![format_host_port(host, relay_port)]
    } else {
        Vec::new()
    };
    (normalized_public_host, effective_relays)
}

#[cfg(test)]
fn resolve_public_host_and_relays(
    public_host: Option<String>,
    relay_servers: Vec<String>,
    relay_port: u16,
) -> (Option<String>, Vec<String>) {
    resolve_public_host_and_relays_with_web_url(public_host, relay_servers, relay_port, None)
}

async fn flush_runtime_state(hub: &RuntimeHub, store: &Store) -> Result<(), String> {
    // F11 / R01: Cancel-safe RAII guard ensures drained DirtyPresence entries (preserving exact
    // `(device_id, binding_version)`) are requeued into `hub` even if an outer timeout cancels
    // this future mid-DB write.
    struct PresenceRequeueGuard<'a> {
        hub: &'a RuntimeHub,
        entries: Vec<cinder_core::DirtyPresence>,
        disarmed: bool,
    }
    impl Drop for PresenceRequeueGuard<'_> {
        fn drop(&mut self) {
            if !self.disarmed && !self.entries.is_empty() {
                self.hub.requeue_dirty_presence(&self.entries);
            }
        }
    }

    let mut presence_err: Option<String> = None;
    let dirty_presence = hub.drain_dirty_presence();
    if !dirty_presence.is_empty() {
        let mut guard = PresenceRequeueGuard {
            hub,
            entries: dirty_presence.clone(),
            disarmed: false,
        };
        match store.flush_presence_batch(&dirty_presence).await {
            Ok(updated) => {
                guard.disarmed = true;
                info!(
                    dirty_count = dirty_presence.len(),
                    updated, "flushed coalesced peer presence batch"
                );
            }
            Err(err) => {
                let count = dirty_presence.len();
                drop(guard);
                warn!(
                    error = %err,
                    count,
                    "failed to flush peer presence batch; requeued for next cycle"
                );
                presence_err = Some(format!(
                    "presence batch flush failed ({count} peers requeued): {err}"
                ));
            }
        }
    }

    let sessions_err = flush_completed_sessions(hub, store).await.err();
    match (presence_err, sessions_err) {
        (None, None) => Ok(()),
        (Some(pe), None) => Err(pe),
        (None, Some(se)) => Err(format!("relay audit flush failed: {se}")),
        (Some(pe), Some(se)) => Err(format!("{pe}; relay audit flush failed: {se}")),
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Keygen { data_dir } => {
            let (keys, created) = ServerKeys::load_or_generate(&data_dir)?;
            if created {
                info!(dir = %data_dir.display(), "generated new libsodium-format id_ed25519 keypair");
            } else {
                info!(dir = %data_dir.display(), "loaded existing id_ed25519 keypair");
            }
            println!("Public Key: {}", keys.public_key_base64());
            Ok(())
        }

        Command::Migrate { storage } => {
            let (store, _key) = open_and_migrate_store(&storage).await?;
            println!("Migrations complete ({} engine).", store.engine_name());
            store.close().await;
            Ok(())
        }

        Command::MigrateRecoveryCodes { storage } => {
            let (store, _key) = open_and_migrate_store(&storage).await?;
            let count = store.migrate_legacy_recovery_codes().await?;
            println!(
                "Migrated legacy TOTP recovery codes for {count} user(s) ({} engine).",
                store.engine_name()
            );
            store.close().await;
            Ok(())
        }

        Command::Doctor {
            storage,
            bind_ip,
            api_bind_ip,
            api_port,
            nat_port,
            rendezvous_port,
            relay_port,
            metrics_bind_ip,
            metrics_port,
            disable_metrics,
            allow_insecure_cookies,
            public_host,
            stun_mode,
            ice_servers,
            skip_port_checks,
            json,
        } => {
            run_doctor(DoctorConfig {
                data_dir: &storage.data_dir,
                database_url: storage.resolved_database_url(),
                master_key_env: storage.master_key.as_deref(),
                bind_ip,
                api_bind_ip,
                api_port,
                nat_port,
                rendezvous_port,
                relay_port,
                metrics_enabled: !disable_metrics,
                metrics_bind_ip,
                metrics_port,
                allow_insecure_cookies,
                public_host: public_host.as_deref(),
                stun_mode,
                ice_servers: &ice_servers,
                check_ports: !skip_port_checks,
                json_output: json,
            })
            .await
        }

        Command::User {
            action:
                UserCommand::Create {
                    storage,
                    username,
                    password,
                    password_stdin,
                    must_change_password,
                    role,
                    email,
                    display_name,
                },
        } => {
            let plain_password = read_cli_password(password, password_stdin, "Password").await?;
            let (store, _key) = open_and_migrate_store(&storage).await?;
            if must_change_password {
                validate_temporary_password(&plain_password, Some(&username))?;
            } else {
                let policy = store.get_password_policy().await?;
                validate_long_term_password(&plain_password, Some(&username), &policy)?;
            }
            let password_hash = hash_password(&plain_password)?;
            let meta = serde_json::json!({
                "source": "cli",
                "username": username,
                "role": role,
                "must_change_password": must_change_password,
            })
            .to_string();
            let create_input = CreateUserInput {
                username,
                email,
                display_name,
                password_hash: Some(password_hash),
                role,
                note: None,
            };
            let audit = Some(SecurityAuditInput {
                event_type: "user.created",
                actor_user_id: None,
                actor_username: Some("cli"),
                actor_ip: None,
                target_type: Some("user"),
                target_id: None,
                metadata_json: Some(&meta),
            });
            let user = if must_change_password {
                store
                    .create_user_with_options(create_input, true, None, audit)
                    .await?
            } else {
                store.create_user_with_audit(create_input, audit).await?
            };
            println!(
                "Created user '{}' (id={}, role={}, must_change_password={})",
                user.username, user.id, user.role, user.must_change_password
            );
            store.close().await;
            Ok(())
        }

        Command::User {
            action:
                UserCommand::SetPassword {
                    storage,
                    username,
                    password,
                    password_stdin,
                    must_change_password,
                },
        } => {
            let plain_password =
                read_cli_password(password, password_stdin, "New password").await?;
            let (store, _key) = open_and_migrate_store(&storage).await?;
            let target = store
                .get_user_by_username(&username)
                .await?
                .ok_or_else(|| format!("user '{username}' not found"))?;
            if must_change_password {
                validate_temporary_password(&plain_password, Some(&target.username))?;
            } else {
                let policy = store.get_password_policy().await?;
                validate_long_term_password(&plain_password, Some(&target.username), &policy)?;
            }
            let new_hash = hash_password(&plain_password)?;
            let meta = serde_json::json!({
                "source": "cli",
                "must_change_password": must_change_password,
            })
            .to_string();
            let updated = store
                .reset_user_password_admin(
                    &target.id,
                    &new_hash,
                    must_change_password,
                    Some(SecurityAuditInput {
                        event_type: "user.password_reset",
                        actor_user_id: None,
                        actor_username: Some("cli"),
                        actor_ip: None,
                        target_type: Some("user"),
                        target_id: Some(&target.id),
                        metadata_json: Some(&meta),
                    }),
                )
                .await?;
            println!(
                "Updated password for '{}' (id={}, token_version={}, must_change_password={}); all prior sessions revoked",
                updated.username, updated.id, updated.token_version, updated.must_change_password
            );
            store.close().await;
            Ok(())
        }

        Command::User {
            action: UserCommand::Reset2fa { storage, username },
        } => {
            let (store, _key) = open_and_migrate_store(&storage).await?;
            let target = store
                .get_user_by_username(&username)
                .await?
                .ok_or_else(|| format!("user '{username}' not found"))?;
            let meta = serde_json::json!({ "source": "cli" }).to_string();
            let updated = store
                .reset_user_totp_admin(
                    &target.id,
                    Some(SecurityAuditInput {
                        event_type: "user.2fa_reset",
                        actor_user_id: None,
                        actor_username: Some("cli"),
                        actor_ip: None,
                        target_type: Some("user"),
                        target_id: Some(&target.id),
                        metadata_json: Some(&meta),
                    }),
                )
                .await?;
            println!(
                "Reset TOTP 2FA for '{}' (id={}, token_version={}); all prior sessions revoked",
                updated.username, updated.id, updated.token_version
            );
            store.close().await;
            Ok(())
        }

        Command::ImportHbbs {
            source,
            storage,
            overwrite_pk,
        } => {
            verify_readable_file(&source)?;
            let (store, _key) = open_and_migrate_store(&storage).await?;
            let summary = store.import_hbbs_sqlite(&source, overwrite_pk).await?;
            println!(
                "Import complete (engine={}): total={}, inserted={}, updated={}, skipped_unchanged={}, skipped_pk_conflict={}, skipped_identity_conflict={}",
                store.engine_name(),
                summary.total_rows,
                summary.inserted,
                summary.updated,
                summary.skipped_unchanged,
                summary.skipped_pk_conflict,
                summary.skipped_identity_conflict
            );
            if !summary.conflict_peer_ids.is_empty() {
                warn!(
                    conflicts = ?summary.conflict_peer_ids,
                    "skipped peers with conflicting public keys or identities (pass --overwrite-pk to replace pk conflicts)"
                );
            }
            store.close().await;
            Ok(())
        }

        Command::Serve {
            storage,
            bind_ip,
            api_bind_ip,
            api_port,
            trusted_proxies,
            allow_insecure_cookies,
            metrics_bind_ip,
            metrics_port,
            metrics_token,
            disable_metrics,
            nat_port,
            rendezvous_port,
            relay_port,
            public_host,
            public_web_url,
            oidc_allow_private_hosts,
            relay_servers,
            always_use_relay,
            stun_mode,
            ice_servers,
            relay_arrival_grace_ms,
            bootstrap_admin_user,
            bootstrap_admin_password,
        } => {
            let validated_public_web_url = match public_web_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(validate_public_web_url(raw)?),
                None => None,
            };

            let (public_host, effective_relays) = resolve_public_host_and_relays_with_web_url(
                public_host,
                relay_servers,
                relay_port,
                validated_public_web_url.as_deref(),
            );
            // Validate CLI/env STUN / ICE server configuration fail-fast before acquiring DB/PG locks.
            let effective_ice_servers = cinder_core::resolve_effective_ice_servers(
                stun_mode,
                public_host.as_deref(),
                rendezvous_port,
                &ice_servers,
            )?;

            // N11: Install Prometheus recorder BEFORE acquiring PG leader lock so initial
            // `cinder_pg_leader_lock_held=1` is captured immediately from startup.
            let prom_handle = if !disable_metrics {
                Some(install_prometheus_recorder().map_err(std::io::Error::other)?)
            } else {
                None
            };

            let (keys, created) = ServerKeys::load_or_generate(&storage.data_dir)?;
            info!(
                dir = %storage.data_dir.display(),
                created,
                public_key = keys.public_key_base64(),
                "loaded server identity key"
            );

            // N01: Fail-closed PostgreSQL single-active-node advisory lock MUST be acquired
            // BEFORE migrations and master-key canary initialization so standby nodes never
            // mutate schema or race empty-DB canary creation.
            let mut pg_leader_lock = if storage.is_postgres() {
                Some(cinder_store::PgLeaderLock::acquire(&storage.resolved_database_url()).await?)
            } else {
                None
            };

            let (store, master_key) = match open_and_migrate_store(&storage).await {
                Ok(res) => res,
                Err(err) => {
                    if let Some(lock) = pg_leader_lock {
                        let _ = lock.release().await;
                    }
                    return Err(err);
                }
            };
            let jwt_signer = master_key.admin_jwt_signer()?;

            // P2-2: Idempotently initialize default system settings (e.g. `audit.retention_days = 90`
            // on fresh/empty DBs) strictly AFTER migrations and BEFORE bootstrap/pruner.
            store.ensure_default_system_settings().await?;

            // Load persisted admin STUN/ICE settings from DB if present, falling back to CLI/env defaults.
            let persisted_stun = store
                .get_system_settings_whitelisted(&[
                    cinder_store::SETTING_STUN_MODE,
                    cinder_store::SETTING_STUN_ICE_SERVERS,
                ])
                .await?;
            let db_stun_mode = persisted_stun
                .get(cinder_store::SETTING_STUN_MODE)
                .and_then(|v| serde_json::from_value::<cinder_core::StunMode>(v.clone()).ok());
            let db_ice_servers = persisted_stun
                .get(cinder_store::SETTING_STUN_ICE_SERVERS)
                .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
            let stun_persisted_in_db = db_stun_mode.is_some() || db_ice_servers.is_some();
            let (effective_stun_mode, effective_custom_ice_servers, effective_ice_servers) =
                if stun_persisted_in_db {
                    let cand_mode = db_stun_mode.unwrap_or(stun_mode);
                    let cand_servers = db_ice_servers.unwrap_or_else(|| ice_servers.clone());
                    match cinder_core::resolve_effective_ice_servers(
                        cand_mode,
                        public_host.as_deref(),
                        rendezvous_port,
                        &cand_servers,
                    ) {
                        Ok(resolved) => (cand_mode, cand_servers, resolved),
                        Err(err) => {
                            warn!(
                                error = %err,
                                "persisted STUN/ICE settings are invalid; falling back to CLI/env defaults"
                            );
                            (stun_mode, ice_servers.clone(), effective_ice_servers)
                        }
                    }
                } else {
                    (stun_mode, ice_servers.clone(), effective_ice_servers)
                };
            let redacted_stun_servers: Vec<String> = effective_ice_servers
                .iter()
                .map(|u| cinder_core::redact_ice_server_url(u))
                .collect();

            if let (Some(user), Some(pass)) = (
                bootstrap_admin_user
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                bootstrap_admin_password
                    .as_deref()
                    .filter(|s| !s.is_empty()),
            ) {
                match store.ensure_bootstrap_admin(user, pass).await? {
                    Some(created_admin) => {
                        info!(
                            username = %created_admin.username,
                            id = %created_admin.id,
                            "bootstrapped initial admin account"
                        );
                    }
                    None => {
                        info!(
                            username = user,
                            "bootstrap admin skipped (database already has users or initial bootstrap already completed)"
                        );
                    }
                }
            }

            if effective_relays.is_empty() && !bind_ip.is_loopback() {
                warn!(
                    relay_port,
                    "neither CINDER_PUBLIC_HOST, CINDER_RELAY_SERVERS, nor CINDER_PUBLIC_WEB_URL is configured; falling back to per-connection server socket IP for relay selection (set CINDER_PUBLIC_HOST when running behind NAT or Docker port-mapping)"
                );
            }
            info!(
                stun_mode = %effective_stun_mode,
                stun_servers = ?redacted_stun_servers,
                rendezvous_udp_port = rendezvous_port,
                persisted_in_db = stun_persisted_in_db,
                "configured STUN / WebRTC ICE mode"
            );

            let setup_info = ServerSetupInfo {
                public_host: public_host.clone(),
                public_key: keys.public_key_base64().to_owned(),
                nat_port,
                rendezvous_port,
                relay_port,
                api_port,
                relay_servers: effective_relays.clone(),
                always_use_relay,
                stun_mode: effective_stun_mode,
                stun_servers: redacted_stun_servers,
            };

            let signal_cfg = SignalConfig {
                bind_ip,
                nat_port,
                rendezvous_port,
                relay_port,
                relay_servers: effective_relays,
                always_use_relay,
                stun_mode: effective_stun_mode,
                ..SignalConfig::default()
            };
            let presence_ttl = signal_cfg.presence_ttl;
            let relay_cfg = RelayConfig {
                bind_ip,
                relay_port,
                arrival_grace: Duration::from_millis(relay_arrival_grace_ms),
                ..RelayConfig::default()
            };
            // R2-P1-05: Ignore empty segments so `CINDER_TRUSTED_PROXIES=""` cleanly disables
            // forwarded-header trust instead of failing CLI parsing on startup.
            let trusted_proxies: Vec<cinder_core::TrustedProxyNet> = trusted_proxies
                .into_iter()
                .map(|raw| raw.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<cinder_core::TrustedProxyNet>().map_err(|e| {
                        format!("invalid --trusted-proxies / CINDER_TRUSTED_PROXIES entry: {e}")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;

            let api_cfg = ApiConfig {
                bind_ip: api_bind_ip,
                api_port,
                trusted_proxies,
                allow_insecure_cookies,
                public_web_url: validated_public_web_url,
                oidc_allow_private_hosts,
            };
            let metrics_cfg = MetricsConfig {
                enabled: !disable_metrics,
                bind_ip: metrics_bind_ip,
                port: metrics_port,
                bearer_token: metrics_token,
            };

            if !api_bind_ip.is_loopback() {
                warn!(
                    api_bind = %api_cfg.bind_addr(),
                    "HTTP account API is bound to a non-loopback address in plaintext; terminate TLS via reverse proxy (Caddy/Nginx) in production"
                );
            }
            if allow_insecure_cookies {
                warn!(
                    "CINDER_ALLOW_INSECURE_COOKIES is enabled — admin refresh cookies omit the Secure flag; restrict to local/LAN dev"
                );
            }
            if metrics_cfg.enabled
                && !metrics_cfg.bind_ip.is_loopback()
                && metrics_cfg.bearer_token.is_none()
            {
                warn!(
                    metrics_bind = %metrics_cfg.bind_addr(),
                    "Prometheus /metrics listener is bound to a non-loopback address without CINDER_METRICS_TOKEN"
                );
            }

            let hub = Arc::new(RuntimeHub::new());
            hub.set_stun_settings(cinder_core::StunSettingsConfig {
                mode: effective_stun_mode,
                ice_servers: effective_custom_ice_servers,
            });
            hub.set_public_web_url(api_cfg.public_web_url.clone());
            if let Ok(settings) = store
                .get_system_settings_whitelisted(&[cinder_store::SETTING_CLIENT_UPDATE_POLICY])
                .await
                && let Some(raw) = settings.get(cinder_store::SETTING_CLIENT_UPDATE_POLICY)
            {
                match serde_json::from_value::<cinder_core::ClientUpdatePolicy>(raw.clone())
                    .map_err(|e| e.to_string())
                    .and_then(|p| p.validated().map_err(|e| e.to_string()))
                {
                    Ok(policy) => {
                        info!(
                            enabled = policy.enabled,
                            target_version = %policy.target_version,
                            min_client_version = %policy.min_client_version,
                            "loaded persisted client update policy"
                        );
                        hub.set_client_update_policy(policy);
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "ignoring corrupt persisted client.update_policy setting; falling back to defaults"
                        );
                    }
                }
            }
            let peer_store = Arc::new(store.clone());
            let admission = Arc::new(cinder_store::PolicyAdmissionHook::new(store.clone()));
            let shutdown = CancellationToken::new();
            // R2-P0-03: Dedicated token for PostgreSQL leader-lock loss, strictly separate from
            // `shutdown` so `flush`/`pruner` cannot race ahead of lock-loss detection in `select!`.
            let pg_lock_lost = CancellationToken::new();
            // N07: Separate planned lock-release token so graceful shutdown keeps the PG leader
            // lock until Phase A drain and Phase B final persistence flush complete.
            let pg_lock_release = CancellationToken::new();

            // N07: Synchronously verify the PG leader lock is still held AFTER migrations
            // and BEFORE binding/serving traffic so startup never runs in a lock-loss blind spot.
            if let Some(ref mut lock) = pg_leader_lock {
                lock.verify_held().await?;
            }

            let pg_lock_handle = pg_leader_lock
                .map(|lock| lock.spawn_monitor(pg_lock_lost.clone(), pg_lock_release.clone()));

            let metrics_handle = if let Some(handle) = prom_handle {
                let metrics_server = MetricsServer::bind(&metrics_cfg, handle).await?;
                Some(tokio::spawn(metrics_server.run(shutdown.clone())))
            } else {
                None
            };

            let signal_server = SignalServer::bind(
                signal_cfg,
                keys.clone(),
                Arc::clone(&hub),
                peer_store,
                Arc::clone(&admission),
            )
            .await?;
            let relay_admission: Arc<dyn cinder_core::RelayAdmissionGate> =
                Arc::clone(&admission) as Arc<dyn cinder_core::RelayAdmissionGate>;
            let relay_server = RelayServer::bind_with_admission(
                relay_cfg,
                keys,
                Arc::clone(&hub),
                relay_admission,
            )
            .await?;
            let ws_bridge = Arc::new(LiveWsTransportBridge {
                signal_state: Arc::clone(signal_server.state()),
                relay_state: Arc::clone(relay_server.state()),
            });
            let api_state = ApiState::new(
                api_cfg,
                store.clone(),
                Arc::clone(&hub),
                jwt_signer,
                presence_ttl,
                setup_info,
                shutdown.clone(),
            )
            .with_ws_bridge(ws_bridge);
            let client_release_sync_handle =
                cinder_api::client_releases::spawn_client_release_sync_loop(api_state.clone());
            let api_server = ApiServer::bind(api_state).await?;

            let sig_handle = tokio::spawn(signal_server.run(shutdown.clone()));
            let rel_handle = tokio::spawn(relay_server.run(shutdown.clone()));
            let api_handle = tokio::spawn(api_server.run(shutdown.clone()));

            let flush_hub = Arc::clone(&hub);
            let flush_store = store.clone();
            let flush_shutdown = shutdown.clone();
            let audit_notify = hub.audit_notify();
            let pruner_store = store.clone();
            let pruner_hub = Arc::clone(&hub);
            let pruner_presence_ttl = presence_ttl;
            let pruner_shutdown = shutdown.clone();
            let pruner_handle = tokio::spawn(async move {
                tokio::select! {
                    () = pruner_shutdown.cancelled() => return,
                    () = tokio::time::sleep(PRUNER_STARTUP_GRACE) => {}
                }
                let mut prune_ticker = tokio::time::interval(PRUNER_INTERVAL);
                prune_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut stale_audit_ticker = tokio::time::interval(Duration::from_secs(60));
                stale_audit_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        () = pruner_shutdown.cancelled() => break,
                        _ = stale_audit_ticker.tick() => {
                            let online_peers = pruner_hub.online_peer_ids(pruner_presence_ttl);
                            let active_relays = pruner_hub.active_relay_target_peer_ids();
                            let seal_offline = pruner_hub.uptime() >= Duration::from_secs(180);
                            match pruner_store
                                .seal_stale_unclosed_client_audits(
                                    &online_peers,
                                    &active_relays,
                                    seal_offline,
                                )
                                .await
                            {
                                Ok(sealed) if sealed > 0 => {
                                    info!(
                                        sealed_rows = sealed,
                                        "sealed stale unclosed client_report connection audit rows"
                                    );
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "failed to seal stale unclosed client_report audits");
                                }
                            }
                        }
                        _ = prune_ticker.tick() => {
                            match pruner_store
                                .run_prune_cycle_now(
                                    cinder_store::AUDIT_PRUNE_BATCH_SIZE,
                                    &pruner_shutdown,
                                )
                                .await
                            {
                                Ok(summary) => {
                                    info!(
                                        retention_days = summary.retention_days,
                                        conn_deleted = summary.connection_audits_deleted,
                                        file_deleted = summary.file_audits_deleted,
                                        sec_deleted = summary.security_audits_deleted,
                                        tokens_deleted = summary.access_tokens_deleted,
                                        challenges_deleted = summary.auth_challenges_deleted,
                                        oidc_sessions_deleted = summary.oidc_auth_sessions_deleted,
                                        stopped_by_zero = summary.stopped_by_retention_zero,
                                        "completed background retention and token prune cycle"
                                    );
                                }
                                Err(err) => {
                                    warn!(error = %err, "background prune cycle failed");
                                }
                            }
                        }
                    }
                }
            });

            let flush_admission = Arc::clone(&admission);
            let flush_handle = tokio::spawn(async move {
                let mut flush_ticker = tokio::time::interval(PRESENCE_FLUSH_INTERVAL);
                flush_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                flush_ticker.tick().await;

                let mut ttl_ticker = tokio::time::interval(Duration::from_secs(5));
                ttl_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ttl_ticker.tick().await;

                // P1-03 + R2-P0-04: Periodically revalidate ALL active relay sessions (both
                // authenticated and anonymous) every 30s and on `policy_epoch` bumps. Uses
                // `revalidate_active_session` which distinguishes definitive policy denials from
                // transient DB errors so a brief DB hiccup never mass-disconnects the fleet.
                let mut reval_ticker = tokio::time::interval(Duration::from_secs(30));
                reval_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                reval_ticker.tick().await;
                let mut last_reval_epoch = flush_hub.policy_epoch();

                let revalidate_active =
                    |hub_ref: Arc<RuntimeHub>,
                     adm_ref: Arc<cinder_store::PolicyAdmissionHook>,
                     stop_ref: CancellationToken| async move {
                        if hub_ref.active_session_count() == 0 {
                            return true;
                        }
                        for session in hub_ref.active_sessions() {
                            if stop_ref.is_cancelled() {
                                return false;
                            }
                            let req = cinder_core::RevalidationRequest {
                                target_peer_id: session.target_peer_id.clone(),
                                target_binding: session.target_binding.clone(),
                                verified_caller: session.verified_caller.clone(),
                            };
                            match adm_ref.revalidate_active_session(&req).await {
                                Ok(cinder_core::AdmissionDecision::Allow { .. }) => {}
                                Ok(cinder_core::AdmissionDecision::Deny { reason }) => {
                                    info!(
                                        session_id = %session.session_id,
                                        target_peer_id = %session.target_peer_id,
                                        reason = %reason,
                                        "disconnecting active relay session after policy/authz revalidation denial"
                                    );
                                    session.cancel.cancel();
                                }
                                Err(err) => {
                                    warn!(
                                        error = %err,
                                        target_peer_id = %session.target_peer_id,
                                        "active session revalidation skipped due to transient store error; preserving active sessions and retrying on next tick"
                                    );
                                    return false;
                                }
                            }
                        }
                        true
                    };

                loop {
                    tokio::select! {
                        () = flush_shutdown.cancelled() => break,
                        () = audit_notify.notified() => {
                            let _ = flush_completed_sessions(&flush_hub, &flush_store).await;
                        }
                        _ = ttl_ticker.tick() => {
                            let _ = flush_hub.expire_stale_peers(presence_ttl);
                            let cur_epoch = flush_hub.policy_epoch();
                            if cur_epoch != last_reval_epoch
                                && revalidate_active(
                                    Arc::clone(&flush_hub),
                                    Arc::clone(&flush_admission),
                                    flush_shutdown.clone(),
                                )
                                .await
                            {
                                last_reval_epoch = cur_epoch;
                            }
                        }
                        _ = reval_ticker.tick() => {
                            let cur_epoch = flush_hub.policy_epoch();
                            if revalidate_active(
                                Arc::clone(&flush_hub),
                                Arc::clone(&flush_admission),
                                flush_shutdown.clone(),
                            )
                            .await
                            {
                                last_reval_epoch = cur_epoch;
                            }
                        }
                        _ = flush_ticker.tick() => {
                            let _ = flush_runtime_state(&flush_hub, &flush_store).await;
                        }
                    }
                }
            });

            // P1-01: Supervise ALL critical background task handles alongside SIGINT/SIGTERM
            // so a listener or monitor crash triggers immediate fail-closed shutdown instead
            // of leaving a zombie primary node holding the PostgreSQL leader lock.
            async fn await_supervised_handle<T>(
                slot: &mut Option<tokio::task::JoinHandle<T>>,
            ) -> Result<T, tokio::task::JoinError> {
                match slot.as_mut() {
                    Some(h) => {
                        let res = h.await;
                        *slot = None;
                        res
                    }
                    None => std::future::pending().await,
                }
            }

            let mut sig_slot = Some(sig_handle);
            let mut rel_slot = Some(rel_handle);
            let mut api_slot = Some(api_handle);
            let mut flush_slot = Some(flush_handle);
            let mut pruner_slot = Some(pruner_handle);
            let mut metrics_slot = metrics_handle;
            let mut pg_lock_slot = pg_lock_handle;
            let mut early_exit_err: Option<String> = None;

            let select_lock_loss = tokio::select! {
                biased;
                () = pg_lock_lost.cancelled() => true,
                res = await_supervised_handle(&mut pg_lock_slot) => {
                    early_exit_err = Some(format!("pg leader lock monitor exited unexpectedly: {res:?}"));
                    true
                }
                () = wait_for_shutdown_signal() => false,
                () = shutdown.cancelled() => false,
                res = await_supervised_handle(&mut sig_slot) => {
                    early_exit_err = Some(format!("signal server exited unexpectedly: {res:?}"));
                    false
                }
                res = await_supervised_handle(&mut rel_slot) => {
                    early_exit_err = Some(format!("relay server exited unexpectedly: {res:?}"));
                    false
                }
                res = await_supervised_handle(&mut api_slot) => {
                    early_exit_err = Some(format!("api server exited unexpectedly: {res:?}"));
                    false
                }
                res = await_supervised_handle(&mut metrics_slot) => {
                    early_exit_err = Some(format!("metrics server exited unexpectedly: {res:?}"));
                    false
                }
                res = await_supervised_handle(&mut flush_slot) => {
                    early_exit_err = Some(format!("runtime flush task exited unexpectedly: {res:?}"));
                    false
                }
                res = await_supervised_handle(&mut pruner_slot) => {
                    early_exit_err = Some(format!("pruner task exited unexpectedly: {res:?}"));
                    false
                }
            };
            let triggered_by_lock_loss = select_lock_loss || pg_lock_lost.is_cancelled();

            if triggered_by_lock_loss {
                error!(
                    "shutdown triggered fail-closed by PostgreSQL leader lock loss; stopping ingress and aborting relays immediately"
                );
            } else if let Some(ref reason) = early_exit_err {
                error!(reason = %reason, "critical background task failed; initiating fail-closed shutdown");
            } else {
                info!(
                    "shutdown signal received: Phase A stopping ingress and aborting active relays"
                );
            }
            shutdown.cancel();
            client_release_sync_handle.abort();

            let checkpoint_budget = ShutdownBudgets::PRODUCTION.phase_b_checkpoint;
            let shutdown_res = run_shutdown_sequence_with_lock_fence(
                ShutdownTasks {
                    signal: sig_slot.unwrap_or_else(|| tokio::spawn(async { Ok(()) })),
                    relay: rel_slot.unwrap_or_else(|| tokio::spawn(async { Ok(()) })),
                    api: api_slot.unwrap_or_else(|| tokio::spawn(async { Ok(()) })),
                    flush: flush_slot.unwrap_or_else(|| tokio::spawn(async {})),
                    pruner: pruner_slot.unwrap_or_else(|| tokio::spawn(async {})),
                    metrics: metrics_slot,
                },
                ShutdownBudgets::PRODUCTION,
                triggered_by_lock_loss,
                Some(&pg_lock_lost),
                Arc::clone(&hub),
                pg_lock_release,
                pg_lock_slot,
                || flush_runtime_state(&hub, &store),
                || async {
                    let mut report = StorageFinalizeReport::default();
                    let busy_budget = checkpoint_budget
                        .saturating_sub(Duration::from_millis(100))
                        .max(Duration::from_millis(100));
                    match store.wal_checkpoint_truncate_bounded(busy_budget).await {
                        Ok(Some(cp)) => {
                            if cp.busy != 0 || cp.checkpointed_frames < cp.log_frames {
                                report.checkpoint_busy = true;
                                warn!(
                                    busy = cp.busy,
                                    log_frames = cp.log_frames,
                                    checkpointed_frames = cp.checkpointed_frames,
                                    "WAL checkpoint completed partially or reported busy reader (committed transactions remain durable in WAL)"
                                );
                            } else {
                                info!(
                                    log_frames = cp.log_frames,
                                    checkpointed_frames = cp.checkpointed_frames,
                                    "WAL checkpoint(TRUNCATE) completed cleanly"
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            report.checkpoint_error = Some(err.to_string());
                            warn!(error = %err, "WAL checkpoint(TRUNCATE) failed during shutdown");
                        }
                    }
                    report
                },
                || async {
                    // N07: Always close DB connection pool BEFORE releasing the PG leader lock so
                    // no pooled DB statement from this process can overlap with a promoted standby.
                    store.close().await;
                },
            )
            .await;
            shutdown_res?;
            if let Some(reason) = early_exit_err {
                return Err(reason.into());
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Default)]
struct StorageFinalizeReport {
    checkpoint_busy: bool,
    checkpoint_error: Option<String>,
}

struct ShutdownTasks<E1, E2, E3, E4> {
    signal: tokio::task::JoinHandle<Result<(), E1>>,
    relay: tokio::task::JoinHandle<Result<(), E2>>,
    api: tokio::task::JoinHandle<Result<(), E3>>,
    flush: tokio::task::JoinHandle<()>,
    pruner: tokio::task::JoinHandle<()>,
    metrics: Option<tokio::task::JoinHandle<Result<(), E4>>>,
}

#[derive(Clone, Copy)]
struct ShutdownBudgets {
    phase_a: Duration,
    abort_grace: Duration,
    phase_b_total: Duration,
    phase_b_flush: Duration,
    phase_b_checkpoint: Duration,
    phase_b_finalize: Duration,
}

impl ShutdownBudgets {
    // #8-B: Phase B sub-budgets strictly fit within the architectural 5-second total cap
    // (`2.8s flush + 0.6s checkpoint + 1.6s finalize = 5.0s`), enforced via a single shared
    // Phase B deadline so sequential slow stages can never exceed `phase_b_total`.
    const PRODUCTION: Self = Self {
        phase_a: Duration::from_secs(2),
        abort_grace: Duration::from_millis(250),
        phase_b_total: Duration::from_secs(5),
        phase_b_flush: Duration::from_millis(2_800),
        phase_b_checkpoint: Duration::from_millis(600),
        phase_b_finalize: Duration::from_millis(1_600),
    };
}

/// Polls a `JoinHandle` at most once: clears `slot` immediately upon completion so a cancelled
/// outer `timeout` + `join!` can NEVER poll an already-completed `JoinHandle` a second time
/// (which panics/aborts in Tokio 1.54+ under `panic = "abort"`).
async fn await_handle_once<T>(
    slot: &mut Option<tokio::task::JoinHandle<T>>,
) -> Option<Result<T, tokio::task::JoinError>> {
    let handle = slot.as_mut()?;
    let res = handle.await;
    *slot = None;
    Some(res)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_shutdown_sequence<
    E1,
    E2,
    E3,
    E4,
    FFlush,
    FutFlush,
    FCheckpoint,
    FutCheckpoint,
    FClose,
    FutClose,
>(
    tasks: ShutdownTasks<E1, E2, E3, E4>,
    budgets: ShutdownBudgets,
    triggered_by_lock_loss: bool,
    hub: Arc<RuntimeHub>,
    pg_lock_release: CancellationToken,
    pg_lock_handle: Option<tokio::task::JoinHandle<PgLockMonitorOutcome>>,
    flush_fn: FFlush,
    checkpoint_fn: FCheckpoint,
    close_fn: FClose,
) -> Result<(), Box<dyn std::error::Error>>
where
    E1: std::fmt::Debug,
    E2: std::fmt::Debug,
    E3: std::fmt::Debug,
    E4: std::fmt::Debug,
    FFlush: FnOnce() -> FutFlush,
    FutFlush: std::future::Future<Output = Result<(), String>>,
    FCheckpoint: FnOnce() -> FutCheckpoint,
    FutCheckpoint: std::future::Future<Output = StorageFinalizeReport>,
    FClose: FnOnce() -> FutClose,
    FutClose: std::future::Future<Output = ()>,
{
    run_shutdown_sequence_with_lock_fence(
        tasks,
        budgets,
        triggered_by_lock_loss,
        None,
        hub,
        pg_lock_release,
        pg_lock_handle,
        flush_fn,
        checkpoint_fn,
        close_fn,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_shutdown_sequence_with_lock_fence<
    E1,
    E2,
    E3,
    E4,
    FFlush,
    FutFlush,
    FCheckpoint,
    FutCheckpoint,
    FClose,
    FutClose,
>(
    tasks: ShutdownTasks<E1, E2, E3, E4>,
    budgets: ShutdownBudgets,
    triggered_by_lock_loss: bool,
    pg_lock_lost: Option<&CancellationToken>,
    hub: Arc<RuntimeHub>,
    pg_lock_release: CancellationToken,
    pg_lock_handle: Option<tokio::task::JoinHandle<PgLockMonitorOutcome>>,
    flush_fn: FFlush,
    checkpoint_fn: FCheckpoint,
    close_fn: FClose,
) -> Result<(), Box<dyn std::error::Error>>
where
    E1: std::fmt::Debug,
    E2: std::fmt::Debug,
    E3: std::fmt::Debug,
    E4: std::fmt::Debug,
    FFlush: FnOnce() -> FutFlush,
    FutFlush: std::future::Future<Output = Result<(), String>>,
    FCheckpoint: FnOnce() -> FutCheckpoint,
    FutCheckpoint: std::future::Future<Output = StorageFinalizeReport>,
    FClose: FnOnce() -> FutClose,
    FutClose: std::future::Future<Output = ()>,
{
    let mut sig_slot = Some(tasks.signal);
    let mut rel_slot = Some(tasks.relay);
    let mut api_slot = Some(tasks.api);
    let mut flush_slot = Some(tasks.flush);
    let mut pruner_slot = Some(tasks.pruner);
    let mut metrics_slot = tasks.metrics;

    // P0-04 + R2-P0-03 Fencing: When this node has already lost the PostgreSQL leader advisory lock,
    // a promoted standby may already own writes. Immediately freeze in-memory presence writes,
    // abort all Phase A tasks without waiting for slow drain, skip Phase B DB flushes and
    // checkpoints entirely, close the pool promptly, and exit fail-closed (non-zero).
    if triggered_by_lock_loss || pg_lock_lost.is_some_and(CancellationToken::is_cancelled) {
        hub.freeze_presence_writes();
        for slot in [
            sig_slot.as_ref().map(|h| h.abort_handle()),
            rel_slot.as_ref().map(|h| h.abort_handle()),
            api_slot.as_ref().map(|h| h.abort_handle()),
            flush_slot.as_ref().map(|h| h.abort_handle()),
            pruner_slot.as_ref().map(|h| h.abort_handle()),
            metrics_slot.as_ref().map(|h| h.abort_handle()),
        ]
        .into_iter()
        .flatten()
        {
            slot.abort();
        }
        let _ = tokio::time::timeout(budgets.abort_grace, async {
            let _ = tokio::join!(
                await_handle_once(&mut sig_slot),
                await_handle_once(&mut rel_slot),
                await_handle_once(&mut api_slot),
                await_handle_once(&mut flush_slot),
                await_handle_once(&mut pruner_slot),
                await_handle_once(&mut metrics_slot),
            );
        })
        .await;
        let dropped_audits = hub.pending_completed_sessions().len();
        let dropped_presence = hub.dirty_presence_len();
        warn!(
            dropped_audits,
            dropped_presence,
            "P0-04 fencing: PostgreSQL leader lock lost; skipping Phase B DB flush/checkpoint and closing pool fail-closed"
        );
        let fence_close_budget = budgets.phase_b_finalize.min(Duration::from_millis(500));
        if tokio::time::timeout(fence_close_budget, close_fn())
            .await
            .is_err()
        {
            warn!(
                budget = ?fence_close_budget,
                "storage pool close timed out during fail-closed lock-loss exit"
            );
        }
        return Err("exiting fail-closed due to PostgreSQL leader lock loss".into());
    }

    let mut phase_a_incomplete = false;
    match tokio::time::timeout(budgets.phase_a, async {
        tokio::join!(
            await_handle_once(&mut sig_slot),
            await_handle_once(&mut rel_slot),
            await_handle_once(&mut api_slot),
            await_handle_once(&mut flush_slot),
            await_handle_once(&mut pruner_slot),
            await_handle_once(&mut metrics_slot),
        )
    })
    .await
    {
        Err(_) => {
            phase_a_incomplete = true;
            // F05/N07/F17: Abort ONLY tasks still remaining in `Some(_)` — already-completed tasks
            // were cleared to `None` inside `await_handle_once` and are NEVER polled again.
            if let Some(ref h) = sig_slot {
                h.abort();
            }
            if let Some(ref h) = rel_slot {
                h.abort();
            }
            if let Some(ref h) = api_slot {
                h.abort();
            }
            if let Some(ref h) = flush_slot {
                h.abort();
            }
            if let Some(ref h) = pruner_slot {
                h.abort();
            }
            if let Some(ref h) = metrics_slot {
                h.abort();
            }
            let _ = tokio::time::timeout(budgets.abort_grace, async {
                let _ = tokio::join!(
                    await_handle_once(&mut sig_slot),
                    await_handle_once(&mut rel_slot),
                    await_handle_once(&mut api_slot),
                    await_handle_once(&mut flush_slot),
                    await_handle_once(&mut pruner_slot),
                    await_handle_once(&mut metrics_slot),
                );
            })
            .await;
            warn!(
                "Phase A shutdown exceeded {:?} budget; aborted remaining ingress/relay/background tasks",
                budgets.phase_a
            );
        }
        Ok((sig, rel, api, fl, pr, met)) => {
            if !matches!(sig, Some(Ok(Ok(())))) {
                phase_a_incomplete = true;
                warn!(result = ?sig, "cinder-signal exited abnormally during shutdown");
            }
            if !matches!(rel, Some(Ok(Ok(())))) {
                phase_a_incomplete = true;
                warn!(result = ?rel, "cinder-relay did not drain cleanly during shutdown");
            }
            if !matches!(api, Some(Ok(Ok(())))) {
                phase_a_incomplete = true;
                warn!(result = ?api, "cinder-api exited abnormally during shutdown");
            }
            if !matches!(fl, Some(Ok(()))) {
                phase_a_incomplete = true;
                warn!(result = ?fl, "background flush task panicked during shutdown");
            }
            if !matches!(pr, Some(Ok(()))) {
                phase_a_incomplete = true;
                warn!(result = ?pr, "background pruner task panicked during shutdown");
            }
            if let Some(m) = met
                && !matches!(m, Ok(Ok(())))
            {
                warn!(result = ?m, "cinder-metrics exited abnormally during shutdown");
            }
        }
    }

    // R05: Freeze RuntimeHub presence writes BEFORE Phase B final drain so no late in-flight
    // signaling handler can enqueue new dirty presence updates after final persistence starts.
    hub.freeze_presence_writes();

    // R2-P0-03: Re-check PostgreSQL leader lock status AFTER Phase A drain and BEFORE executing
    // Phase B `flush_fn()`. If leadership was lost during graceful drain, fence all DB writes.
    if pg_lock_lost.is_some_and(CancellationToken::is_cancelled) {
        let dropped_audits = hub.pending_completed_sessions().len();
        let dropped_presence = hub.dirty_presence_len();
        warn!(
            dropped_audits,
            dropped_presence,
            "R2-P0-03 fencing: PostgreSQL leader lock lost during Phase A drain; skipping Phase B DB flush/checkpoint fail-closed"
        );
        let fence_close_budget = budgets.phase_b_finalize.min(Duration::from_millis(500));
        if tokio::time::timeout(fence_close_budget, close_fn())
            .await
            .is_err()
        {
            warn!(
                budget = ?fence_close_budget,
                "storage pool close timed out during fail-closed lock-loss exit"
            );
        }
        return Err("exiting fail-closed due to PostgreSQL leader lock loss".into());
    }

    // Phase B (#8 / #8-B): Share a single overall `phase_b_total` deadline across final
    // persistence flush, bounded WAL checkpoint, DB pool close, and PG lock release so
    // sequential slow stages never exceed the architectural 5s Phase B ceiling.
    info!("Phase B flushing pending presence & relay audits and finalizing storage");
    let phase_b_deadline = tokio::time::Instant::now() + budgets.phase_b_total;
    let remaining_phase_b =
        || phase_b_deadline.saturating_duration_since(tokio::time::Instant::now());

    let flush_budget = budgets.phase_b_flush.min(remaining_phase_b());
    let flush_outcome = tokio::time::timeout(flush_budget, flush_fn()).await;
    let remaining_audits = hub.pending_completed_sessions().len();
    let remaining_presence = hub.dirty_presence_len();
    // F05/N07: Approve voluntary early PG leader-lock release ONLY when Phase A drained cleanly,
    // Phase B final persistence succeeded (`Ok(Ok(()))`) with zero unpersisted items remaining,
    // AND storage pool close confirmed within budget.
    let clean_before_close = !triggered_by_lock_loss
        && !phase_a_incomplete
        && matches!(flush_outcome, Ok(Ok(())))
        && remaining_audits == 0
        && remaining_presence == 0;

    // #8: Give WAL checkpoint its own bounded sub-budget separate from pool close so a
    // long-running SQLite reader holding WAL frames never starves `store.close()` or forces
    // a spurious non-zero exit (committed transactions are already fsync-durable in WAL).
    let checkpoint_budget = budgets.phase_b_checkpoint.min(remaining_phase_b());
    let storage_report = match tokio::time::timeout(checkpoint_budget, checkpoint_fn()).await {
        Ok(report) => report,
        Err(_) => {
            warn!(
                budget = ?checkpoint_budget,
                "Phase B WAL checkpoint exceeded dedicated budget; proceeding to storage pool close (committed transactions remain durable in WAL)"
            );
            StorageFinalizeReport {
                checkpoint_busy: true,
                checkpoint_error: None,
            }
        }
    };

    let finalize_started = std::time::Instant::now();
    let close_budget = budgets.phase_b_finalize.min(remaining_phase_b());
    let pool_close_timed_out = match tokio::time::timeout(close_budget, close_fn()).await {
        Ok(()) => false,
        Err(_) => {
            warn!(
                budget = ?close_budget,
                "Phase B storage pool close timed out"
            );
            true
        }
    };

    let mut pg_lock_handoff_issue: Option<String> = None;
    let pg_lock_status: &'static str;
    if clean_before_close && !pool_close_timed_out {
        pg_lock_release.cancel();
        if let Some(lock_task) = pg_lock_handle {
            let remaining_budget = budgets
                .phase_b_finalize
                .saturating_sub(finalize_started.elapsed())
                .min(remaining_phase_b());
            match tokio::time::timeout(remaining_budget, lock_task).await {
                Ok(Ok(PgLockMonitorOutcome::ReleasedCleanly)) => {
                    pg_lock_status = "released_cleanly";
                }
                Ok(Ok(PgLockMonitorOutcome::AlreadyLost)) => {
                    pg_lock_status = "already_lost";
                    warn!("PG leader lock was already lost before planned shutdown handoff");
                    pg_lock_handoff_issue = Some(
                        "PG leader lock was already lost before planned shutdown handoff"
                            .to_owned(),
                    );
                }
                Ok(Ok(PgLockMonitorOutcome::UnlockNotHeld)) => {
                    pg_lock_status = "unlock_not_held";
                    warn!("pg_advisory_unlock reported lock was not held during shutdown handoff");
                    pg_lock_handoff_issue = Some(
                        "PG leader lock handoff failed: pg_advisory_unlock returned false"
                            .to_owned(),
                    );
                }
                Ok(Ok(PgLockMonitorOutcome::UnlockSqlError(err))) => {
                    pg_lock_status = "unlock_sql_error";
                    warn!(error = %err, "pg_advisory_unlock SQL error during shutdown handoff");
                    pg_lock_handoff_issue =
                        Some(format!("PG leader lock handoff SQL error: {err}"));
                }
                Ok(Ok(PgLockMonitorOutcome::UnlockTimedOut)) => {
                    pg_lock_status = "unlock_timed_out";
                    warn!("pg_advisory_unlock timed out during shutdown handoff");
                    pg_lock_handoff_issue = Some(
                        "PG leader lock handoff timed out waiting for pg_advisory_unlock"
                            .to_owned(),
                    );
                }
                Ok(Err(join_err)) => {
                    pg_lock_status = "join_error";
                    warn!(error = ?join_err, "PG leader lock monitor task failed during shutdown handoff");
                    pg_lock_handoff_issue =
                        Some(format!("PG leader lock handoff task failed: {join_err}"));
                }
                Err(_) => {
                    pg_lock_status = "timed_out";
                    warn!(
                        budget = ?remaining_budget,
                        "PG leader lock monitor task timed out during shutdown handoff"
                    );
                    pg_lock_handoff_issue =
                        Some("PG leader lock handoff timed out before confirmation".to_owned());
                }
            }
        } else {
            pg_lock_status = "not_applicable";
        }
    } else if !triggered_by_lock_loss && pg_lock_handle.is_some() {
        pg_lock_status = "skipped_deferred_to_exit";
        warn!(
            phase_a_incomplete,
            flush_ok = matches!(flush_outcome, Ok(Ok(()))),
            pool_close_timed_out,
            remaining_audits,
            remaining_presence,
            "skipping early PG leader lock release after incomplete or failed shutdown; lock will release on process exit"
        );
    } else {
        pg_lock_status = if triggered_by_lock_loss {
            "lost"
        } else {
            "not_applicable"
        };
    }

    let checkpoint_status = if storage_report.checkpoint_error.is_some() {
        "error"
    } else if storage_report.checkpoint_busy {
        "busy_wal_durable"
    } else {
        "clean_or_na"
    };

    if triggered_by_lock_loss {
        return Err("exiting fail-closed due to PostgreSQL leader lock loss".into());
    }

    match flush_outcome {
        Err(_) => Err(format!(
            "Phase B persistence flush timed out ({remaining_audits} unpersisted relay audits, {remaining_presence} pending presence updates remaining; pool_close_timed_out={pool_close_timed_out}, pg_lock={pg_lock_status})"
        )
        .into()),
        Ok(Err(err)) => Err(format!(
            "Phase B persistence flush failed ({remaining_audits} unpersisted relay audits, {remaining_presence} pending presence updates remaining; pool_close_timed_out={pool_close_timed_out}, pg_lock={pg_lock_status}): {err}"
        )
        .into()),
        Ok(Ok(())) if remaining_audits > 0 || remaining_presence > 0 || phase_a_incomplete => {
            Err(format!(
                "shutdown finished with incomplete drain (phase_a_incomplete={phase_a_incomplete}, remaining_audits={remaining_audits}, remaining_presence={remaining_presence}, pool_close_timed_out={pool_close_timed_out}, pg_lock={pg_lock_status})"
            )
            .into())
        }
        Ok(Ok(())) if pool_close_timed_out => Err(format!(
            "Phase B storage pool close timed out (checkpoint={checkpoint_status}, pg_lock={pg_lock_status})"
        )
        .into()),
        Ok(Ok(())) if pg_lock_handoff_issue.is_some() => Err(format!(
            "Phase B shutdown failed to confirm PG leader lock handoff (checkpoint={checkpoint_status}): {}",
            pg_lock_handoff_issue.unwrap_or_default()
        )
        .into()),
        Ok(Ok(())) => {
            info!(
                checkpoint = checkpoint_status,
                pool_close = "clean",
                pg_lock = pg_lock_status,
                "Phase B shutdown complete"
            );
            Ok(())
        }
    }
}

async fn read_cli_password(
    flag: Option<String>,
    from_stdin: bool,
    prompt_label: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if flag.is_some() && from_stdin {
        return Err("cannot specify both --password and --password-stdin".into());
    }
    if let Some(pw) = flag {
        return Ok(pw);
    }
    if from_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            return Err("empty password read from stdin".into());
        }
        return Ok(line);
    }
    if !std::io::stdin().is_terminal() {
        return Err("stdin is not a terminal; pass --password-stdin or --password".into());
    }

    let mut stderr = std::io::stderr();
    write!(stderr, "{prompt_label}: ")?;
    stderr.flush()?;

    // Disable TTY echo using standard POSIX `stty` (zero `unsafe` code, zero extra crates),
    // ensuring echo is restored via RAII Drop guard even on error or Ctrl-C.
    #[cfg(unix)]
    struct EchoRestoreGuard {
        disabled: bool,
    }
    #[cfg(unix)]
    impl Drop for EchoRestoreGuard {
        fn drop(&mut self) {
            if self.disabled {
                let _ = std::process::Command::new("stty")
                    .arg("echo")
                    .stdin(std::process::Stdio::inherit())
                    .status();
            }
        }
    }

    #[cfg(unix)]
    let _guard = {
        let ok = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            let _ = writeln!(stderr);
            return Err(
                "unable to disable TTY echo (POSIX stty unavailable in minimal/distroless container); pass --password-stdin instead"
                    .into(),
            );
        }
        EchoRestoreGuard { disabled: true }
    };

    let read_task = tokio::task::spawn_blocking(|| -> Result<String, std::io::Error> {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line)
    });
    let mut line = tokio::select! {
        res = read_task => res.map_err(|e| format!("password prompt task failed: {e}"))??,
        _ = tokio::signal::ctrl_c() => {
            #[cfg(unix)]
            drop(_guard);
            let _ = writeln!(stderr);
            return Err("password prompt interrupted by Ctrl-C".into());
        }
    };
    #[cfg(unix)]
    drop(_guard);
    writeln!(stderr)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("password must not be empty".into());
    }
    Ok(line)
}

fn verify_readable_file(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if !path.is_file() {
        return Err(format!(
            "source file does not exist or is not a file: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    #[test]
    fn format_host_port_brackets_bare_ipv6_and_preserves_hostnames() {
        assert_eq!(
            format_host_port("2001:db8::1", 21117),
            "[2001:db8::1]:21117"
        );
        assert_eq!(
            format_host_port("[2001:db8::1]", 21117),
            "[2001:db8::1]:21117"
        );
        assert_eq!(format_host_port("::1", 31117), "[::1]:31117");
        assert_eq!(
            format_host_port("rd.example.com", 21117),
            "rd.example.com:21117"
        );
        assert_eq!(
            format_host_port("198.51.100.1", 21117),
            "198.51.100.1:21117"
        );
    }

    #[test]
    fn resolve_public_host_and_relays_ignores_empty_strings() {
        // N12: Missing, empty, or whitespace-only CINDER_PUBLIC_HOST / CINDER_RELAY_SERVERS
        // MUST NOT emit `:21117`.
        assert_eq!(
            resolve_public_host_and_relays(None, vec![], 21117),
            (None, vec![])
        );
        assert_eq!(
            resolve_public_host_and_relays(Some(String::new()), vec![String::new()], 21117),
            (None, vec![])
        );
        assert_eq!(
            resolve_public_host_and_relays(Some("   ".to_owned()), vec!["  ".to_owned()], 21117),
            (None, vec![])
        );
        assert_eq!(
            resolve_public_host_and_relays(Some("rd.example.com".to_owned()), vec![], 21117),
            (
                Some("rd.example.com".to_owned()),
                vec!["rd.example.com:21117".to_owned()]
            )
        );
        assert_eq!(
            resolve_public_host_and_relays(Some("2001:db8::1".to_owned()), vec![], 21117),
            (
                Some("2001:db8::1".to_owned()),
                vec!["[2001:db8::1]:21117".to_owned()]
            )
        );
    }

    #[tokio::test]
    async fn doctor_on_empty_dir_creates_no_files_and_detects_wrong_or_missing_master_key() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cinderdesk.sqlite3");
        let db_url = format!("sqlite://{}", db_path.display());

        let base_cfg = |master_key_env: Option<&'static str>| DoctorConfig {
            data_dir: dir.path(),
            database_url: db_url.clone(),
            master_key_env,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: 21114,
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            metrics_enabled: false,
            metrics_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 9090,
            allow_insecure_cookies: false,
            public_host: None,
            stun_mode: cinder_core::StunMode::Builtin,
            ice_servers: &[],
            check_ports: false,
            json_output: true,
        };

        // 1. N08: Empty directory doctor MUST succeed AND leave ZERO files on disk!
        run_doctor(base_cfg(None))
            .await
            .expect("doctor on fresh dir");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "N08: doctor must not create SQLite or WAL files in an empty directory"
        );

        // 2. Subsequent first-time store init MUST succeed cleanly (no F06 false-positive block!)
        let storage = StorageArgs {
            data_dir: dir.path().to_path_buf(),
            database_url: Some(db_url.clone()),
            db_path: None,
            master_key: None,
        };
        let (store, _key) = open_and_migrate_store(&storage)
            .await
            .expect("first serve init after doctor must succeed");
        store.close().await;

        // 3. Doctor with valid generated master.key on initialized DB MUST pass
        run_doctor(base_cfg(None))
            .await
            .expect("doctor with matching master.key must pass");

        // 4. Doctor with WRONG master key via env MUST FAIL (never report healthy!)
        let wrong_hex = "ff".repeat(32);
        let wrong_ref: &'static str = Box::leak(wrong_hex.into_boxed_str());
        assert!(
            run_doctor(base_cfg(Some(wrong_ref))).await.is_err(),
            "N08: doctor MUST fail when master key cannot decrypt database canary"
        );

        // 5. Doctor with MISSING master.key against initialized DB MUST FAIL!
        std::fs::remove_file(dir.path().join("master.key")).unwrap();
        assert!(
            run_doctor(base_cfg(None)).await.is_err(),
            "N08: doctor MUST fail when initialized database has no master key"
        );

        // 6. N08: SQLite path pointing to an existing directory MUST FAIL (never report healthy!)
        let mut dir_db_cfg = base_cfg(None);
        dir_db_cfg.database_url = dir.path().to_string_lossy().into_owned();
        assert!(
            run_doctor(dir_db_cfg).await.is_err(),
            "N08: doctor MUST fail when SQLite path is a directory"
        );

        // 7. N08: Existing id_ed25519 without id_ed25519.pub MUST NOT write .pub during doctor!
        let key_only_dir = TempDir::new().unwrap();
        let (_keys, _) = ServerKeys::load_or_generate(key_only_dir.path()).unwrap();
        std::fs::remove_file(key_only_dir.path().join("id_ed25519.pub")).unwrap();
        let ro_cfg = DoctorConfig {
            data_dir: key_only_dir.path(),
            database_url: key_only_dir
                .path()
                .join("fresh.sqlite3")
                .to_string_lossy()
                .into_owned(),
            master_key_env: None,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: 21114,
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port: 21117,
            metrics_enabled: false,
            metrics_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 9090,
            allow_insecure_cookies: false,
            public_host: None,
            stun_mode: cinder_core::StunMode::Builtin,
            ice_servers: &[],
            check_ports: false,
            json_output: true,
        };
        run_doctor(ro_cfg)
            .await
            .expect("doctor with missing .pub should warn without failing");
        assert!(
            !key_only_dir.path().join("id_ed25519.pub").exists(),
            "N08: read-only doctor must NOT create missing id_ed25519.pub"
        );

        // 8. N08: When port checks are enabled, an occupied port MUST fail doctor preflight!
        let busy_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let busy_port = busy_listener.local_addr().unwrap().port();
        let busy_cfg = DoctorConfig {
            data_dir: key_only_dir.path(),
            database_url: key_only_dir
                .path()
                .join("fresh.sqlite3")
                .to_string_lossy()
                .into_owned(),
            master_key_env: None,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port: busy_port,
            nat_port: 0,
            rendezvous_port: 0,
            relay_port: 0,
            metrics_enabled: false,
            metrics_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 0,
            allow_insecure_cookies: false,
            public_host: None,
            stun_mode: cinder_core::StunMode::Builtin,
            ice_servers: &[],
            check_ports: true,
            json_output: true,
        };
        assert!(
            run_doctor(busy_cfg).await.is_err(),
            "N08: doctor with port checks enabled MUST fail when a required port is occupied"
        );
        drop(busy_listener);
    }

    /// F05/N07: Partial Phase A completion + timeout MUST NOT panic/abort by double-polling
    /// an already-completed JoinHandle, MUST still execute Phase B final flush, and MUST NOT
    /// release the PG leader lock early.
    #[tokio::test]
    async fn shutdown_sequence_handles_partial_phase_a_timeout_without_panic_and_runs_phase_b() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let hub = Arc::new(RuntimeHub::new());
        let pg_lock_release = CancellationToken::new();
        let lock_released = Arc::new(AtomicBool::new(false));
        let lock_released_bg = Arc::clone(&lock_released);
        let release_bg = pg_lock_release.clone();
        let pg_lock_handle = tokio::spawn(async move {
            release_bg.cancelled().await;
            lock_released_bg.store(true, Ordering::SeqCst);
            PgLockMonitorOutcome::ReleasedCleanly
        });

        let flush_called = Arc::new(AtomicBool::new(false));
        let flush_called_cb = Arc::clone(&flush_called);
        let close_called = Arc::new(AtomicBool::new(false));
        let close_called_cb = Arc::clone(&close_called);

        let res = run_shutdown_sequence(
            ShutdownTasks {
                // Completes immediately so its JoinHandle is consumed inside the first join!
                signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                // Hangs past Phase A budget so timeout fires with partial completion!
                relay: tokio::spawn(async {
                    std::future::pending::<Result<(), &'static str>>().await
                }),
                api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                flush: tokio::spawn(async {}),
                pruner: tokio::spawn(async {}),
                metrics: Some(tokio::spawn(async { Ok::<(), &'static str>(()) })),
            },
            ShutdownBudgets {
                phase_a: Duration::from_millis(40),
                abort_grace: Duration::from_millis(50),
                phase_b_total: Duration::from_millis(600),
                phase_b_flush: Duration::from_millis(200),
                phase_b_checkpoint: Duration::from_millis(200),
                phase_b_finalize: Duration::from_millis(200),
            },
            false,
            hub,
            pg_lock_release.clone(),
            Some(pg_lock_handle),
            move || async move {
                flush_called_cb.store(true, Ordering::SeqCst);
                Ok(())
            },
            || async { StorageFinalizeReport::default() },
            move || async move {
                close_called_cb.store(true, Ordering::SeqCst);
            },
        )
        .await;

        assert!(res.is_err(), "incomplete Phase A drain must exit non-zero");
        assert!(
            flush_called.load(Ordering::SeqCst),
            "F05/N07: Phase B final flush MUST still execute after partial Phase A timeout"
        );
        assert!(close_called.load(Ordering::SeqCst));
        assert!(
            !pg_lock_release.is_cancelled() && !lock_released.load(Ordering::SeqCst),
            "N07: PG leader lock must NOT be voluntarily released early after incomplete Phase A"
        );
    }

    /// F05/N07: A fast-failing Phase B persistence flush (`Ok(Err(...))`) MUST NOT satisfy
    /// `clean_for_early_lock_release`, and clean shutdown MUST close DB before releasing lock.
    #[tokio::test]
    async fn shutdown_sequence_gates_early_pg_lock_release_on_actual_flush_success() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Case 1: Fast DB error during Phase B flush -> must NOT release PG lock early
        {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let release_bg = pg_lock_release.clone();
            let pg_lock_handle = tokio::spawn(async move {
                release_bg.cancelled().await;
                PgLockMonitorOutcome::ReleasedCleanly
            });

            let res = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(600),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Err("simulated DB write failure".to_owned()) },
                || async { StorageFinalizeReport::default() },
                || async {},
            )
            .await;

            assert!(res.is_err(), "failed Phase B flush must exit non-zero");
            assert!(
                !pg_lock_release.is_cancelled(),
                "N07: Ok(Err(_)) from Phase B flush MUST NOT trigger early PG leader lock release"
            );
        }

        // Case 2: Clean Phase A + Clean Phase B -> close DB strictly BEFORE releasing PG lock
        {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let db_closed = Arc::new(AtomicBool::new(false));
            let db_closed_in_lock = Arc::clone(&db_closed);
            let lock_saw_db_closed = Arc::new(AtomicBool::new(false));
            let lock_saw_db_closed_bg = Arc::clone(&lock_saw_db_closed);
            let release_bg = pg_lock_release.clone();
            let pg_lock_handle = tokio::spawn(async move {
                release_bg.cancelled().await;
                lock_saw_db_closed_bg
                    .store(db_closed_in_lock.load(Ordering::SeqCst), Ordering::SeqCst);
                PgLockMonitorOutcome::ReleasedCleanly
            });

            let db_closed_cb = Arc::clone(&db_closed);
            let res = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(600),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Ok(()) },
                || async { StorageFinalizeReport::default() },
                move || async move {
                    db_closed_cb.store(true, Ordering::SeqCst);
                },
            )
            .await;

            assert!(res.is_ok(), "clean shutdown must succeed: {res:?}");
            assert!(pg_lock_release.is_cancelled());
            assert!(
                lock_saw_db_closed.load(Ordering::SeqCst),
                "N07: DB pool must close BEFORE PG leader lock is released"
            );
        }
    }

    /// R05: An in-flight UDP RegisterPeer awaiting slow storage across a Phase A forced abort
    /// MUST NOT enqueue dirty presence records or send a late UDP success reply after Phase B drain.
    #[tokio::test]
    async fn shutdown_abort_prevents_late_udp_write_or_reply_after_phase_b_drain() {
        use cinder_core::{
            AllowAllHook, CoreError, PeerBinding, PeerRecord, PeerStore, RegisterPkOutcome,
            ServerKeys, SignalConfig,
        };
        use cinder_proto::pb::{RegisterPeer, RendezvousMessage, rendezvous_message};
        use cinder_signal::SignalServer;
        use prost::Message as _;
        use tokio::net::UdpSocket;
        use tokio::sync::Notify;

        struct BlockingPeerStore {
            entered: Arc<Notify>,
            release: Arc<Notify>,
            record: PeerRecord,
        }
        impl PeerStore for BlockingPeerStore {
            async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>, CoreError> {
                if peer_id == self.record.peer_id {
                    self.entered.notify_one();
                    self.release.notified().await;
                    return Ok(Some(self.record.clone()));
                }
                Ok(None)
            }
            async fn upsert_peer(&self, _record: PeerRecord) -> Result<(), CoreError> {
                Ok(())
            }
            async fn register_peer_pk(
                &self,
                _record: PeerRecord,
            ) -> Result<RegisterPkOutcome, CoreError> {
                Ok(RegisterPkOutcome::Ok)
            }
        }

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let store = Arc::new(BlockingPeerStore {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            record: PeerRecord {
                peer_id: "900100001".to_owned(),
                binding: Some(PeerBinding {
                    device_id: "dev-900100001".to_owned(),
                    binding_version: 1,
                }),
                hw_uuid: b"hw-9001".to_vec(),
                pk: vec![0x42; 32],
                last_ip: "127.0.0.1".to_owned(),
                updated_at: time::OffsetDateTime::now_utc(),
            },
        });

        let hub = Arc::new(RuntimeHub::new());
        let keys = ServerKeys::generate();
        let cfg = SignalConfig {
            bind_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            nat_port: 0,
            rendezvous_port: 0,
            ..SignalConfig::default()
        };
        let signal_server =
            SignalServer::bind(cfg, keys, Arc::clone(&hub), store, Arc::new(AllowAllHook))
                .await
                .unwrap();
        let udp_addr = signal_server.udp_addr().unwrap();

        let shutdown = CancellationToken::new();
        let sig_handle = tokio::spawn(signal_server.run(shutdown.clone()));

        // Send a UDP RegisterPeer datagram that enters BlockingPeerStore::get_peer and blocks
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req = RendezvousMessage {
            union: Some(rendezvous_message::Union::RegisterPeer(RegisterPeer {
                id: "900100001".to_owned(),
                serial: 0,
            })),
        };
        client_sock
            .send_to(&req.encode_to_vec(), udp_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("UDP handler should enter slow peer store");

        // Trigger shutdown + simulate a slow sibling task that forces Phase A timeout/abort
        shutdown.cancel();
        let pg_lock_release = CancellationToken::new();
        let pg_release_bg = pg_lock_release.clone();
        let pg_lock_handle = tokio::spawn(async move {
            pg_release_bg.cancelled().await;
            PgLockMonitorOutcome::ReleasedCleanly
        });

        let hub_for_flush = Arc::clone(&hub);
        let release_after_phase_a = Arc::clone(&release);
        let res = run_shutdown_sequence(
            ShutdownTasks {
                signal: sig_handle,
                relay: tokio::spawn(async {
                    std::future::pending::<Result<(), &'static str>>().await
                }),
                api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                flush: tokio::spawn(async {}),
                pruner: tokio::spawn(async {}),
                metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
            },
            ShutdownBudgets {
                phase_a: Duration::from_millis(40),
                abort_grace: Duration::from_millis(50),
                phase_b_total: Duration::from_millis(600),
                phase_b_flush: Duration::from_millis(200),
                phase_b_checkpoint: Duration::from_millis(200),
                phase_b_finalize: Duration::from_millis(200),
            },
            false,
            Arc::clone(&hub),
            pg_lock_release.clone(),
            Some(pg_lock_handle),
            move || async move {
                // Release the blocked storage call DURING Phase B final drain
                release_after_phase_a.notify_waiters();
                let _ = hub_for_flush.drain_dirty_presence();
                Ok(())
            },
            || async { StorageFinalizeReport::default() },
            || async {},
        )
        .await;

        assert!(res.is_err(), "forced Phase A timeout must exit non-zero");
        assert!(
            !pg_lock_release.is_cancelled(),
            "PG lock must NOT be released early after Phase A timeout"
        );
        assert!(
            hub.is_presence_writes_frozen(),
            "R05: hub writes must be frozen before Phase B final drain"
        );
        // Even if anything still woke up after release, no dirty presence or UDP reply may appear
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            hub.dirty_presence_len(),
            0,
            "R05: no late dirty presence record may appear after Phase B final drain"
        );
        let mut buf = [0u8; 512];
        let late_reply =
            tokio::time::timeout(Duration::from_millis(80), client_sock.recv_from(&mut buf)).await;
        assert!(
            late_reply.is_err(),
            "R05: no late UDP success response may be sent after shutdown abort/freeze"
        );
    }

    /// R08: Storage pool close timeout and PG lock handoff timeout MUST fail shutdown with
    /// explicit stage attribution; SQLite checkpoint-busy (WAL durable) remains clean exit 0.
    #[tokio::test]
    async fn shutdown_sequence_reports_finalize_and_lock_handoff_timeouts_explicitly() {
        // Case 1: Pool close timeout -> non-zero exit mentioning storage pool close & skips PG release
        {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let release_bg = pg_lock_release.clone();
            let pg_lock_handle = tokio::spawn(async move {
                release_bg.cancelled().await;
                PgLockMonitorOutcome::ReleasedCleanly
            });

            let err = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(500),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(40),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Ok(()) },
                || async { StorageFinalizeReport::default() },
                || async { std::future::pending::<()>().await },
            )
            .await
            .expect_err("R08: storage pool close timeout must exit non-zero");

            assert!(
                err.to_string().contains("pool close timed out"),
                "unexpected error message: {err}"
            );
            assert!(
                !pg_lock_release.is_cancelled(),
                "R08: PG lock must NOT be voluntarily released when DB pool close timed out"
            );
        }

        // Case 2: PG lock handoff task hangs -> non-zero exit mentioning PG leader lock handoff
        {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let pg_lock_handle =
                tokio::spawn(async move { std::future::pending::<PgLockMonitorOutcome>().await });

            let err = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(500),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(60),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Ok(()) },
                || async { StorageFinalizeReport::default() },
                || async {},
            )
            .await
            .expect_err("R08: PG leader lock handoff timeout must exit non-zero");

            assert!(
                err.to_string().contains("PG leader lock handoff"),
                "unexpected error message: {err}"
            );
        }

        // Case 3: SQLite WAL checkpoint busy (committed transactions durable) + clean close -> Ok(())
        {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let res = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(600),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release,
                None,
                || async { Ok(()) },
                || async {
                    StorageFinalizeReport {
                        checkpoint_busy: true,
                        checkpoint_error: None,
                    }
                },
                || async {},
            )
            .await;

            assert!(
                res.is_ok(),
                "R08: SQLite busy checkpoint after durable commit + clean close must still exit 0: {res:?}"
            );
        }

        // Case 4 (#7): Non-confirmed PG lock outcomes MUST exit non-zero instead of logging released_cleanly
        for outcome in [
            PgLockMonitorOutcome::AlreadyLost,
            PgLockMonitorOutcome::UnlockNotHeld,
            PgLockMonitorOutcome::UnlockSqlError("connection reset".to_owned()),
            PgLockMonitorOutcome::UnlockTimedOut,
        ] {
            let hub = Arc::new(RuntimeHub::new());
            let pg_lock_release = CancellationToken::new();
            let release_bg = pg_lock_release.clone();
            let ret = outcome.clone();
            let pg_lock_handle = tokio::spawn(async move {
                release_bg.cancelled().await;
                ret
            });
            let err = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    pruner: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_total: Duration::from_millis(600),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_checkpoint: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release,
                Some(pg_lock_handle),
                || async { Ok(()) },
                || async { StorageFinalizeReport::default() },
                || async {},
            )
            .await
            .expect_err("#7: unconfirmed PG lock release outcome must fail shutdown");
            assert!(
                err.to_string().contains("PG leader lock"),
                "#7: unexpected error for {outcome:?}: {err}"
            );
        }
    }

    /// #8: Under a REAL concurrent SQLite reader transaction holding WAL frames, bounded
    /// WAL checkpoint MUST NOT starve `store.close()` or force a non-zero shutdown exit,
    /// and all committed writes MUST survive reopening the database.
    #[tokio::test]
    async fn sqlite_shutdown_with_real_long_reader_exits_zero_and_preserves_committed_data() {
        use sqlx::Connection as _;
        use sqlx::sqlite::SqliteConnectOptions;

        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cinderdesk.sqlite3");
        let mk = MasterKey::generate();
        let store = Store::connect_sqlite_file(&db_path, mk.db_envelope().unwrap())
            .await
            .unwrap();
        store.migrate().await.unwrap();

        // Hold an open external SQLite read transaction so WAL frames cannot be truncated
        let mut reader =
            sqlx::SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        sqlx::query("BEGIN DEFERRED")
            .execute(&mut reader)
            .await
            .unwrap();
        let _: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&mut reader)
            .await
            .unwrap();

        // Commit a real user write into WAL while the long reader holds the older snapshot
        let committed_user = store
            .create_user(CreateUserInput {
                username: "wal_durable_user".to_owned(),
                email: None,
                display_name: None,
                password_hash: Some(hash_password("StrongPass!1").unwrap()),
                role: "admin".to_owned(),
                note: None,
            })
            .await
            .unwrap();

        let started = std::time::Instant::now();
        let hub = Arc::new(RuntimeHub::new());
        let pg_lock_release = CancellationToken::new();
        let res = run_shutdown_sequence(
            ShutdownTasks {
                signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                flush: tokio::spawn(async {}),
                pruner: tokio::spawn(async {}),
                metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
            },
            ShutdownBudgets {
                phase_a: Duration::from_millis(200),
                abort_grace: Duration::from_millis(50),
                phase_b_total: Duration::from_millis(1200),
                phase_b_flush: Duration::from_millis(200),
                phase_b_checkpoint: Duration::from_millis(350),
                phase_b_finalize: Duration::from_millis(500),
            },
            false,
            hub,
            pg_lock_release,
            None,
            || async { Ok(()) },
            || async {
                let mut report = StorageFinalizeReport::default();
                match store
                    .wal_checkpoint_truncate_bounded(Duration::from_millis(150))
                    .await
                {
                    Ok(Some(cp)) if cp.busy != 0 || cp.checkpointed_frames < cp.log_frames => {
                        report.checkpoint_busy = true;
                    }
                    Ok(_) => {}
                    Err(e) => report.checkpoint_error = Some(e.to_string()),
                }
                report
            },
            || async {
                store.close().await;
            },
        )
        .await;

        assert!(
            res.is_ok(),
            "#8: SQLite shutdown under active long reader must still exit 0: {res:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "#8: bounded checkpoint + close must not block for 5s busy_timeout (elapsed={:?})",
            started.elapsed()
        );

        // Release reader and reopen store -> committed user MUST be intact!
        sqlx::query("ROLLBACK").execute(&mut reader).await.unwrap();
        reader.close().await.unwrap();

        let reopened = Store::connect_sqlite_file(&db_path, mk.db_envelope().unwrap())
            .await
            .unwrap();
        let fetched = reopened
            .get_user_by_id(&committed_user.id)
            .await
            .unwrap()
            .expect("#8: committed user must survive busy-WAL shutdown");
        assert_eq!(fetched.username, "wal_durable_user");
        reopened.close().await;
    }

    /// S6a & S6b: `doctor` detects mismatched/corrupted `id_ed25519.pub` without modifying
    /// files on disk AND rejects duplicate TCP listener bindings while allowing same-port TCP+UDP.
    #[tokio::test]
    async fn doctor_verifies_pub_file_integrity_readonly_and_detects_duplicate_tcp_ports() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("cinderdesk.sqlite3");
        let db_url = format!("sqlite://{}", db_path.display());

        let (keys, _) = ServerKeys::load_or_generate(dir.path()).unwrap();
        let other_keys = ServerKeys::generate();
        let pub_path = dir.path().join("id_ed25519.pub");

        let make_cfg = |api_port: u16, relay_port: u16| DoctorConfig {
            data_dir: dir.path(),
            database_url: db_url.clone(),
            master_key_env: None,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            api_port,
            nat_port: 21115,
            rendezvous_port: 21116,
            relay_port,
            metrics_enabled: false,
            metrics_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 9090,
            allow_insecure_cookies: false,
            public_host: None,
            stun_mode: cinder_core::StunMode::Builtin,
            ice_servers: &[],
            check_ports: false,
            json_output: false,
        };

        // 1. Matched `.pub` + non-conflicting TCP ports (and legal same-port TCP+UDP 21116) -> Ok
        assert!(
            run_doctor(make_cfg(21114, 21117)).await.is_ok(),
            "S6a/S6b: valid matched .pub and distinct TCP ports must pass"
        );

        // 2. S6b: Duplicate non-zero TCP bind address (api_port == relay_port) -> Fail
        assert!(
            run_doctor(make_cfg(21117, 21117)).await.is_err(),
            "S6b: duplicate TCP port across API and relay must fail doctor"
        );

        // 3. S6a: Mismatched `.pub` (valid base64 of a DIFFERENT key) -> Fail & file untouched
        let mismatch_bytes = other_keys.public_key_base64().as_bytes().to_vec();
        std::fs::write(&pub_path, &mismatch_bytes).unwrap();
        assert!(
            run_doctor(make_cfg(21114, 21117)).await.is_err(),
            "S6a: mismatched id_ed25519.pub must fail doctor"
        );
        assert_eq!(
            std::fs::read(&pub_path).unwrap(),
            mismatch_bytes,
            "S6a: read-only doctor must never overwrite mismatched .pub"
        );

        // 4. S6a: Corrupted `.pub` (invalid base64) -> Fail & file untouched
        let corrupt_bytes = b"not-valid-base64!!!".to_vec();
        std::fs::write(&pub_path, &corrupt_bytes).unwrap();
        assert!(
            run_doctor(make_cfg(21114, 21117)).await.is_err(),
            "S6a: corrupted id_ed25519.pub must fail doctor"
        );
        assert_eq!(
            std::fs::read(&pub_path).unwrap(),
            corrupt_bytes,
            "S6a: read-only doctor must never modify corrupted .pub"
        );

        // 5. S6a: Missing `.pub` -> Warn (passes without creating file)
        std::fs::remove_file(&pub_path).unwrap();
        assert!(
            run_doctor(make_cfg(21114, 21117)).await.is_ok(),
            "S6a: missing id_ed25519.pub should warn without failing"
        );
        assert!(
            !pub_path.exists(),
            "S6a: read-only doctor must never create missing .pub"
        );
        let _ = keys;
    }

    /// #8-B: Phase B production sub-budgets fit within the architectural 5-second total cap,
    /// and a shared `phase_b_total` deadline caps cumulative elapsed time even when multiple
    /// stages stall sequentially.
    #[tokio::test]
    async fn shutdown_sequence_enforces_shared_phase_b_total_budget_across_stalled_stages() {
        assert_eq!(
            ShutdownBudgets::PRODUCTION.phase_b_total,
            Duration::from_secs(5)
        );
        assert!(
            ShutdownBudgets::PRODUCTION.phase_b_flush
                + ShutdownBudgets::PRODUCTION.phase_b_checkpoint
                + ShutdownBudgets::PRODUCTION.phase_b_finalize
                <= ShutdownBudgets::PRODUCTION.phase_b_total,
            "#8-B: production Phase B sub-budgets must sum to <= phase_b_total (5s)"
        );

        let hub = Arc::new(RuntimeHub::new());
        let pg_lock_release = CancellationToken::new();
        let started = std::time::Instant::now();
        let err = run_shutdown_sequence(
            ShutdownTasks {
                signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                flush: tokio::spawn(async {}),
                pruner: tokio::spawn(async {}),
                metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
            },
            ShutdownBudgets {
                phase_a: Duration::from_millis(200),
                abort_grace: Duration::from_millis(50),
                // Deliberately set sub-budgets whose sum (300ms) exceeds total cap (120ms)
                phase_b_total: Duration::from_millis(120),
                phase_b_flush: Duration::from_millis(100),
                phase_b_checkpoint: Duration::from_millis(100),
                phase_b_finalize: Duration::from_millis(100),
            },
            false,
            hub,
            pg_lock_release,
            None,
            || async { std::future::pending::<Result<(), String>>().await },
            || async { std::future::pending::<StorageFinalizeReport>().await },
            || async { std::future::pending::<()>().await },
        )
        .await
        .expect_err("#8-B: stalled Phase B must exit non-zero");

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(260),
            "#8-B: shared phase_b_total deadline must prevent cumulative sub-budget overrun (elapsed={elapsed:?})"
        );
        assert!(
            err.to_string().contains("persistence flush timed out"),
            "#8-B: unexpected error attribution: {err}"
        );
    }

    /// P0-04: When shutdown is triggered by PostgreSQL leader lock loss, the fenced node MUST
    /// immediately freeze writes, abort Phase A tasks without waiting for slow drain, NEVER run
    /// Phase B DB flush or checkpoint, close the DB pool promptly, and return non-zero error.
    #[tokio::test]
    async fn p0_04_lock_loss_shutdown_skips_phase_b_writes_and_exits_fast() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let hub = Arc::new(RuntimeHub::new());
        let pg_lock_release = CancellationToken::new();
        let flush_called = Arc::new(AtomicBool::new(false));
        let checkpoint_called = Arc::new(AtomicBool::new(false));
        let close_called = Arc::new(AtomicBool::new(false));

        let flush_flag = Arc::clone(&flush_called);
        let cp_flag = Arc::clone(&checkpoint_called);
        let close_flag = Arc::clone(&close_called);

        let started = std::time::Instant::now();
        let err = run_shutdown_sequence(
            ShutdownTasks {
                signal: tokio::spawn(async {
                    std::future::pending::<Result<(), &'static str>>().await
                }),
                relay: tokio::spawn(async {
                    std::future::pending::<Result<(), &'static str>>().await
                }),
                api: tokio::spawn(async {
                    std::future::pending::<Result<(), &'static str>>().await
                }),
                flush: tokio::spawn(async { std::future::pending::<()>().await }),
                pruner: tokio::spawn(async { std::future::pending::<()>().await }),
                metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
            },
            ShutdownBudgets {
                phase_a: Duration::from_secs(5),
                abort_grace: Duration::from_millis(200),
                phase_b_total: Duration::from_secs(5),
                phase_b_flush: Duration::from_secs(3),
                phase_b_checkpoint: Duration::from_secs(1),
                phase_b_finalize: Duration::from_secs(1),
            },
            true,
            Arc::clone(&hub),
            pg_lock_release.clone(),
            None,
            move || async move {
                flush_flag.store(true, Ordering::SeqCst);
                Ok(())
            },
            move || async move {
                cp_flag.store(true, Ordering::SeqCst);
                StorageFinalizeReport::default()
            },
            move || async move {
                close_flag.store(true, Ordering::SeqCst);
            },
        )
        .await
        .expect_err("P0-04: lock loss must exit non-zero");

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "P0-04: lock-loss shutdown must skip slow Phase A/B waits (elapsed={elapsed:?})"
        );
        assert!(hub.is_presence_writes_frozen());
        assert!(
            !flush_called.load(Ordering::SeqCst),
            "P0-04: fenced node MUST NOT execute Phase B DB flush after lock loss"
        );
        assert!(
            !checkpoint_called.load(Ordering::SeqCst),
            "P0-04: fenced node MUST NOT execute Phase B checkpoint after lock loss"
        );
        assert!(
            close_called.load(Ordering::SeqCst),
            "P0-04: fenced node MUST close DB pool before exiting"
        );
        assert!(
            !pg_lock_release.is_cancelled(),
            "P0-04: lock-loss exit must not signal voluntary unlock"
        );
        assert!(err.to_string().contains("leader lock loss"));
    }
}
