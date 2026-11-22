#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod doctor;

use cinder_api::{ApiServer, ApiState, MetricsServer, install_prometheus_recorder};
use cinder_core::{
    AllowAllHook, ApiConfig, MasterKey, MetricsConfig, RelayConfig, RuntimeHub, ServerKeys,
    ServerSetupInfo, SignalConfig, hash_password,
};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use cinder_store::{CreateUserInput, Store};
use clap::{Args, Parser, Subcommand};
use doctor::{DoctorConfig, run_doctor};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const PRESENCE_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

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

        /// Comma-separated reverse-proxy IPs trusted to supply X-Forwarded-For / X-Real-IP / X-Forwarded-Proto
        #[arg(long, env = "CINDER_TRUSTED_PROXIES", value_delimiter = ',')]
        trusted_proxies: Vec<IpAddr>,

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

        /// Comma-separated relay servers advertised to clients (overrides --public-host)
        #[arg(long, env = "CINDER_RELAY_SERVERS", value_delimiter = ',')]
        relay_servers: Vec<String>,

        /// Force all connections through relay
        #[arg(long, env = "CINDER_ALWAYS_USE_RELAY", default_value_t = false)]
        always_use_relay: bool,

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

        #[arg(long)]
        password: String,

        /// User role: admin, operator, or user
        #[arg(long, default_value = "user")]
        role: String,

        #[arg(long)]
        email: Option<String>,

        #[arg(long)]
        display_name: Option<String>,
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
    // F06: For SQLite, refuse to silently generate a fresh master key if an existing non-empty DB exists.
    // For PostgreSQL, allow auto-gen only if master.key is absent and DB has no existing canary (verified below).
    let existing_sqlite_db = if storage.is_postgres() {
        false
    } else {
        let p = db_url
            .strip_prefix("sqlite://")
            .or_else(|| db_url.strip_prefix("sqlite:"))
            .unwrap_or(&db_url);
        std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
    };

    let (master_key, generated) = MasterKey::load_or_generate_checked(
        storage.master_key.as_deref(),
        &storage.data_dir,
        !existing_sqlite_db,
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
    let mut persisted = 0usize;
    let mut first_err: Option<String> = None;
    for session in &pending {
        match store.record_completed_relay_session(session).await {
            Ok(()) => {
                hub.ack_completed_session(session.session_id);
                persisted += 1;
            }
            Err(err) => {
                warn!(
                    error = %err,
                    session_id = %session.session_id,
                    "failed to persist completed relay session audit (retaining in queue for retry)"
                );
                if first_err.is_none() {
                    first_err = Some(err.to_string());
                }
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
/// so explicit empty strings (e.g. Compose `${CINDER_PUBLIC_HOST:-}`) never synthesize `:21117` (N12).
fn resolve_public_host_and_relays(
    public_host: Option<String>,
    relay_servers: Vec<String>,
    relay_port: u16,
) -> (Option<String>, Vec<String>) {
    let normalized_public_host = public_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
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

async fn flush_runtime_state(hub: &RuntimeHub, store: &Store) -> Result<(), String> {
    // F11: Cancel-safe RAII guard ensures drained presence IDs are requeued into `hub`
    // even if an outer `tokio::time::timeout` cancels this future mid-DB write.
    struct PresenceRequeueGuard<'a> {
        hub: &'a RuntimeHub,
        ids: Vec<String>,
        disarmed: bool,
    }
    impl Drop for PresenceRequeueGuard<'_> {
        fn drop(&mut self) {
            if !self.disarmed && !self.ids.is_empty() {
                self.hub.requeue_dirty_presence(&self.ids);
            }
        }
    }

    let mut presence_err: Option<String> = None;
    let dirty_presence = hub.drain_dirty_presence();
    if !dirty_presence.is_empty() {
        let mut guard = PresenceRequeueGuard {
            hub,
            ids: dirty_presence.iter().map(|(id, _, _)| id.clone()).collect(),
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
                    role,
                    email,
                    display_name,
                },
        } => {
            if password.len() < 8 {
                return Err("password must be at least 8 characters".into());
            }
            let (store, _key) = open_and_migrate_store(&storage).await?;
            let password_hash = hash_password(&password)?;
            let user = store
                .create_user(CreateUserInput {
                    username,
                    email,
                    display_name,
                    password_hash: Some(password_hash),
                    role,
                    note: None,
                })
                .await?;
            println!(
                "Created user '{}' (id={}, role={})",
                user.username, user.id, user.role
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
            relay_servers,
            always_use_relay,
            relay_arrival_grace_ms,
            bootstrap_admin_user,
            bootstrap_admin_password,
        } => {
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
                            "bootstrap admin account already exists; skipping"
                        );
                    }
                }
            }

            let (public_host, effective_relays) =
                resolve_public_host_and_relays(public_host, relay_servers, relay_port);

            let setup_info = ServerSetupInfo {
                public_host: public_host.clone(),
                public_key: keys.public_key_base64().to_owned(),
                nat_port,
                rendezvous_port,
                relay_port,
                api_port,
                relay_servers: effective_relays.clone(),
                always_use_relay,
            };

            let signal_cfg = SignalConfig {
                bind_ip,
                nat_port,
                rendezvous_port,
                relay_servers: effective_relays,
                always_use_relay,
                ..SignalConfig::default()
            };
            let presence_ttl = signal_cfg.presence_ttl;
            let relay_cfg = RelayConfig {
                bind_ip,
                relay_port,
                arrival_grace: Duration::from_millis(relay_arrival_grace_ms),
                ..RelayConfig::default()
            };
            let api_cfg = ApiConfig {
                bind_ip: api_bind_ip,
                api_port,
                trusted_proxies,
                allow_insecure_cookies,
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
            let peer_store = Arc::new(store.clone());
            let admission = Arc::new(AllowAllHook);
            let shutdown = CancellationToken::new();
            // N07: Separate planned lock-release token so graceful shutdown keeps the PG leader
            // lock until Phase A drain and Phase B final persistence flush complete.
            let pg_lock_release = CancellationToken::new();

            // N07: Synchronously verify the PG leader lock is still held AFTER migrations
            // and BEFORE binding/serving traffic so startup never runs in a lock-loss blind spot.
            if let Some(ref mut lock) = pg_leader_lock {
                lock.verify_held().await?;
            }

            let pg_lock_handle = pg_leader_lock
                .map(|lock| lock.spawn_monitor(shutdown.clone(), pg_lock_release.clone()));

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
                admission,
            )
            .await?;
            let relay_server = RelayServer::bind(relay_cfg, keys, Arc::clone(&hub)).await?;
            let api_state = ApiState::new(
                api_cfg,
                store.clone(),
                Arc::clone(&hub),
                jwt_signer,
                presence_ttl,
                setup_info,
                shutdown.clone(),
            );
            let api_server = ApiServer::bind(api_state).await?;

            let sig_handle = tokio::spawn(signal_server.run(shutdown.clone()));
            let rel_handle = tokio::spawn(relay_server.run(shutdown.clone()));
            let api_handle = tokio::spawn(api_server.run(shutdown.clone()));

            let flush_hub = Arc::clone(&hub);
            let flush_store = store.clone();
            let flush_shutdown = shutdown.clone();
            let audit_notify = hub.audit_notify();
            let flush_handle = tokio::spawn(async move {
                let mut flush_ticker = tokio::time::interval(PRESENCE_FLUSH_INTERVAL);
                flush_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                flush_ticker.tick().await;

                let mut ttl_ticker = tokio::time::interval(Duration::from_secs(5));
                ttl_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ttl_ticker.tick().await;

                loop {
                    tokio::select! {
                        () = flush_shutdown.cancelled() => break,
                        () = audit_notify.notified() => {
                            let _ = flush_completed_sessions(&flush_hub, &flush_store).await;
                        }
                        _ = ttl_ticker.tick() => {
                            let _ = flush_hub.expire_stale_peers(presence_ttl);
                        }
                        _ = flush_ticker.tick() => {
                            let _ = flush_runtime_state(&flush_hub, &flush_store).await;
                        }
                    }
                }
            });

            let triggered_by_lock_loss = tokio::select! {
                () = wait_for_shutdown_signal() => false,
                () = shutdown.cancelled() => true,
            };

            if triggered_by_lock_loss {
                error!(
                    "shutdown triggered fail-closed by PostgreSQL leader lock loss; stopping ingress and aborting relays immediately"
                );
            } else {
                info!(
                    "shutdown signal received: Phase A stopping ingress and aborting active relays"
                );
            }
            shutdown.cancel();

            run_shutdown_sequence(
                ShutdownTasks {
                    signal: sig_handle,
                    relay: rel_handle,
                    api: api_handle,
                    flush: flush_handle,
                    metrics: metrics_handle,
                },
                ShutdownBudgets::PRODUCTION,
                triggered_by_lock_loss,
                Arc::clone(&hub),
                pg_lock_release,
                pg_lock_handle,
                || flush_runtime_state(&hub, &store),
                || async {
                    match store.wal_checkpoint_truncate().await {
                        Ok(Some(report)) => {
                            if report.busy != 0 || report.checkpointed_frames < report.log_frames {
                                warn!(
                                    busy = report.busy,
                                    log_frames = report.log_frames,
                                    checkpointed_frames = report.checkpointed_frames,
                                    "WAL checkpoint completed partially or reported busy reader (committed transactions remain durable in WAL)"
                                );
                            } else {
                                info!(
                                    log_frames = report.log_frames,
                                    checkpointed_frames = report.checkpointed_frames,
                                    "WAL checkpoint(TRUNCATE) completed cleanly"
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(error = %err, "WAL checkpoint(TRUNCATE) failed during shutdown");
                        }
                    }
                    // N07: Always close DB connection pool BEFORE releasing the PG leader lock so
                    // no pooled DB statement from this process can overlap with a promoted standby.
                    store.close().await;
                },
            )
            .await
        }
    }
}

struct ShutdownTasks<E1, E2, E3, E4> {
    signal: tokio::task::JoinHandle<Result<(), E1>>,
    relay: tokio::task::JoinHandle<Result<(), E2>>,
    api: tokio::task::JoinHandle<Result<(), E3>>,
    flush: tokio::task::JoinHandle<()>,
    metrics: Option<tokio::task::JoinHandle<Result<(), E4>>>,
}

#[derive(Clone, Copy)]
struct ShutdownBudgets {
    phase_a: Duration,
    abort_grace: Duration,
    phase_b_flush: Duration,
    phase_b_finalize: Duration,
}

impl ShutdownBudgets {
    const PRODUCTION: Self = Self {
        phase_a: Duration::from_secs(2),
        abort_grace: Duration::from_millis(250),
        phase_b_flush: Duration::from_secs(3),
        phase_b_finalize: Duration::from_secs(2),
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

#[allow(clippy::too_many_arguments)]
async fn run_shutdown_sequence<E1, E2, E3, E4, FFlush, FutFlush, FClose, FutClose>(
    tasks: ShutdownTasks<E1, E2, E3, E4>,
    budgets: ShutdownBudgets,
    triggered_by_lock_loss: bool,
    hub: Arc<RuntimeHub>,
    pg_lock_release: CancellationToken,
    pg_lock_handle: Option<tokio::task::JoinHandle<()>>,
    flush_fn: FFlush,
    close_fn: FClose,
) -> Result<(), Box<dyn std::error::Error>>
where
    E1: std::fmt::Debug,
    E2: std::fmt::Debug,
    E3: std::fmt::Debug,
    E4: std::fmt::Debug,
    FFlush: FnOnce() -> FutFlush,
    FutFlush: std::future::Future<Output = Result<(), String>>,
    FClose: FnOnce() -> FutClose,
    FutClose: std::future::Future<Output = ()>,
{
    let mut sig_slot = Some(tasks.signal);
    let mut rel_slot = Some(tasks.relay);
    let mut api_slot = Some(tasks.api);
    let mut flush_slot = Some(tasks.flush);
    let mut metrics_slot = tasks.metrics;

    let mut phase_a_incomplete = false;
    match tokio::time::timeout(budgets.phase_a, async {
        tokio::join!(
            await_handle_once(&mut sig_slot),
            await_handle_once(&mut rel_slot),
            await_handle_once(&mut api_slot),
            await_handle_once(&mut flush_slot),
            await_handle_once(&mut metrics_slot),
        )
    })
    .await
    {
        Err(_) => {
            phase_a_incomplete = true;
            // F05/N07: Abort ONLY tasks still remaining in `Some(_)` — already-completed tasks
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
            if let Some(ref h) = metrics_slot {
                h.abort();
            }
            let _ = tokio::time::timeout(budgets.abort_grace, async {
                let _ = tokio::join!(
                    await_handle_once(&mut sig_slot),
                    await_handle_once(&mut rel_slot),
                    await_handle_once(&mut api_slot),
                    await_handle_once(&mut flush_slot),
                    await_handle_once(&mut metrics_slot),
                );
            })
            .await;
            warn!(
                "Phase A shutdown exceeded {:?} budget; aborted remaining ingress/relay tasks",
                budgets.phase_a
            );
        }
        Ok((sig, rel, api, fl, met)) => {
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
            if let Some(m) = met
                && !matches!(m, Ok(Ok(())))
            {
                warn!(result = ?m, "cinder-metrics exited abnormally during shutdown");
            }
        }
    }

    // Phase B: Final persistence flush separated from WAL checkpoint, DB pool close & PG lock release
    info!("Phase B flushing pending presence & relay audits and finalizing storage");
    let flush_outcome = tokio::time::timeout(budgets.phase_b_flush, flush_fn()).await;
    let remaining_audits = hub.pending_completed_sessions().len();
    let remaining_presence = hub.dirty_presence_len();
    // F05/N07: Approve voluntary early PG leader-lock release ONLY when Phase A drained cleanly
    // AND Phase B final persistence succeeded (`Ok(Ok(()))`) with zero unpersisted items remaining.
    let clean_for_early_lock_release = !triggered_by_lock_loss
        && !phase_a_incomplete
        && matches!(flush_outcome, Ok(Ok(())))
        && remaining_audits == 0
        && remaining_presence == 0;

    let _ = tokio::time::timeout(budgets.phase_b_finalize, async {
        close_fn().await;
        if clean_for_early_lock_release {
            pg_lock_release.cancel();
            if let Some(lock_task) = pg_lock_handle {
                let _ = lock_task.await;
            }
        } else if !triggered_by_lock_loss && pg_lock_handle.is_some() {
            warn!(
                phase_a_incomplete,
                flush_ok = matches!(flush_outcome, Ok(Ok(()))),
                remaining_audits,
                remaining_presence,
                "skipping early PG leader lock release after incomplete or failed shutdown; lock will release on process exit"
            );
        }
    })
    .await;

    if triggered_by_lock_loss {
        return Err("exiting fail-closed due to PostgreSQL leader lock loss".into());
    }

    match flush_outcome {
        Err(_) => Err(format!(
            "Phase B persistence flush timed out ({remaining_audits} unpersisted relay audits, {remaining_presence} pending presence updates remaining)"
        )
        .into()),
        Ok(Err(err)) => Err(format!(
            "Phase B persistence flush failed ({remaining_audits} unpersisted relay audits, {remaining_presence} pending presence updates remaining): {err}"
        )
        .into()),
        Ok(Ok(())) if remaining_audits > 0 || remaining_presence > 0 || phase_a_incomplete => {
            Err(format!(
                "shutdown finished with incomplete drain (phase_a_incomplete={phase_a_incomplete}, remaining_audits={remaining_audits}, remaining_presence={remaining_presence})"
            )
            .into())
        }
        Ok(Ok(())) => {
            info!("Phase B shutdown complete");
            Ok(())
        }
    }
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
                metrics: Some(tokio::spawn(async { Ok::<(), &'static str>(()) })),
            },
            ShutdownBudgets {
                phase_a: Duration::from_millis(40),
                abort_grace: Duration::from_millis(50),
                phase_b_flush: Duration::from_millis(200),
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
            });

            let res = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Err("simulated DB write failure".to_owned()) },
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
            });

            let db_closed_cb = Arc::clone(&db_closed);
            let res = run_shutdown_sequence(
                ShutdownTasks {
                    signal: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    relay: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    api: tokio::spawn(async { Ok::<(), &'static str>(()) }),
                    flush: tokio::spawn(async {}),
                    metrics: None::<tokio::task::JoinHandle<Result<(), &'static str>>>,
                },
                ShutdownBudgets {
                    phase_a: Duration::from_millis(200),
                    abort_grace: Duration::from_millis(50),
                    phase_b_flush: Duration::from_millis(200),
                    phase_b_finalize: Duration::from_millis(200),
                },
                false,
                hub,
                pg_lock_release.clone(),
                Some(pg_lock_handle),
                || async { Ok(()) },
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
}
