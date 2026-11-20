#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use cinder_api::ApiServer;
use cinder_core::{
    AllowAllHook, ApiConfig, MasterKey, RelayConfig, RuntimeHub, ServerKeys, SignalConfig,
    hash_password,
};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use cinder_store::{CreateUserInput, SqliteStore};
use clap::{Args, Parser, Subcommand};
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

    /// Explicit SQLite database file path (defaults to <data-dir>/cinderdesk.sqlite3)
    #[arg(long, env = "CINDER_DB_PATH")]
    db_path: Option<PathBuf>,

    /// 32-byte hex/base64 master encryption key (if omitted, reads/generates <data-dir>/master.key)
    #[arg(long, env = "CINDER_MASTER_KEY")]
    master_key: Option<String>,
}

impl StorageArgs {
    fn resolved_db_path(&self) -> PathBuf {
        self.db_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("cinderdesk.sqlite3"))
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start embedded hbbs (:21115, :21116), hbbr (:21117), and HTTP API (:21114) in one runtime
    Serve {
        #[command(flatten)]
        storage: StorageArgs,

        /// Bind IP address for signaling and relay listeners
        #[arg(long, env = "CINDER_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        bind_ip: IpAddr,

        /// Bind IP address for the HTTP API server (use 127.0.0.1 behind Caddy/Nginx)
        #[arg(long, env = "CINDER_API_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        api_bind_ip: IpAddr,

        /// HTTP Client & Control Plane API port
        #[arg(long, env = "CINDER_API_PORT", default_value_t = 21114)]
        api_port: u16,

        /// Comma-separated reverse-proxy IPs trusted to supply X-Forwarded-For / X-Real-IP
        #[arg(long, env = "CINDER_TRUSTED_PROXIES", value_delimiter = ',')]
        trusted_proxies: Vec<IpAddr>,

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
) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let (master_key, generated) =
        MasterKey::load_or_generate(storage.master_key.as_deref(), &storage.data_dir)?;
    if generated {
        let key_path = storage.data_dir.join("master.key");
        warn!(
            path = %key_path.display(),
            "generated new CinderDesk master encryption key (0600) — back up this file or set CINDER_MASTER_KEY; losing it makes encrypted DB columns unrecoverable"
        );
    }

    let envelope = master_key.db_envelope()?;
    let db_path = storage.resolved_db_path();
    let store = SqliteStore::connect_file(&db_path, envelope).await?;
    store.migrate().await?;
    info!(db_path = %db_path.display(), "SQLite store initialized");
    Ok(store)
}

async fn flush_runtime_state(hub: &RuntimeHub, store: &SqliteStore) {
    let dirty_presence = hub.drain_dirty_presence();
    if !dirty_presence.is_empty() {
        match store.flush_presence_batch(&dirty_presence).await {
            Ok(updated) => {
                info!(
                    dirty_count = dirty_presence.len(),
                    updated, "flushed coalesced peer presence batch"
                );
            }
            Err(err) => {
                warn!(error = %err, count = dirty_presence.len(), "failed to flush peer presence batch");
            }
        }
    }

    let completed_sessions = hub.drain_completed_sessions();
    if !completed_sessions.is_empty() {
        let mut persisted = 0usize;
        for session in &completed_sessions {
            match store.record_completed_relay_session(session).await {
                Ok(()) => persisted += 1,
                Err(err) => {
                    warn!(
                        error = %err,
                        session_id = %session.session_id,
                        "failed to persist completed relay session audit"
                    );
                }
            }
        }
        info!(
            total = completed_sessions.len(),
            persisted, "persisted completed relay session audits"
        );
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
            let store = open_and_migrate_store(&storage).await?;
            let db_path = storage.resolved_db_path();
            store.close().await;
            println!("Migrations complete: {}", db_path.display());
            Ok(())
        }
        Command::User { action } => match action {
            UserCommand::Create {
                storage,
                username,
                password,
                role,
                email,
                display_name,
            } => {
                let store = open_and_migrate_store(&storage).await?;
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
                store.close().await;
                println!(
                    "Created user '{}' (id={}, role={})",
                    user.username, user.id, user.role
                );
                Ok(())
            }
        },
        Command::ImportHbbs {
            source,
            storage,
            overwrite_pk,
        } => {
            verify_readable_file(&source)?;
            let store = open_and_migrate_store(&storage).await?;
            let summary = store.import_hbbs_sqlite(&source, overwrite_pk).await?;
            store.close().await;
            println!(
                "Import complete from {}: total={}, inserted={}, updated={}, skipped_unchanged={}, skipped_pk_conflict={}",
                source.display(),
                summary.total_rows,
                summary.inserted,
                summary.updated,
                summary.skipped_unchanged,
                summary.skipped_pk_conflict
            );
            if !summary.conflict_peer_ids.is_empty() {
                println!(
                    "Conflicting peer_ids (re-run with --overwrite-pk to replace): {}",
                    summary.conflict_peer_ids.join(", ")
                );
            }
            Ok(())
        }
        Command::Serve {
            storage,
            bind_ip,
            api_bind_ip,
            api_port,
            trusted_proxies,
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
            let (keys, created) = ServerKeys::load_or_generate(&storage.data_dir)?;
            info!(
                dir = %storage.data_dir.display(),
                created,
                public_key = %keys.public_key_base64(),
                "loaded server identity key"
            );

            let store = open_and_migrate_store(&storage).await?;

            if let (Some(admin_user), Some(admin_pass)) = (
                bootstrap_admin_user.as_deref(),
                bootstrap_admin_password.as_deref(),
            ) && !admin_user.trim().is_empty()
                && !admin_pass.is_empty()
            {
                match store.ensure_bootstrap_admin(admin_user, admin_pass).await? {
                    Some(user) => {
                        info!(username = %user.username, id = %user.id, "bootstrapped initial admin user");
                    }
                    None => {
                        info!(username = %admin_user, "bootstrap admin user already exists; skipping");
                    }
                }
            }

            let effective_relays = if !relay_servers.is_empty() {
                relay_servers
            } else if let Some(host) = public_host {
                vec![format!("{host}:{relay_port}")]
            } else {
                Vec::new()
            };

            let signal_cfg = SignalConfig {
                bind_ip,
                nat_port,
                rendezvous_port,
                relay_servers: effective_relays,
                always_use_relay,
                ..SignalConfig::default()
            };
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
            };

            let hub = Arc::new(RuntimeHub::new());
            let peer_store = Arc::new(store.clone());
            let admission = Arc::new(AllowAllHook);

            let signal_server = SignalServer::bind(
                signal_cfg,
                keys.clone(),
                Arc::clone(&hub),
                peer_store,
                admission,
            )
            .await?;
            let relay_server = RelayServer::bind(relay_cfg, keys, Arc::clone(&hub)).await?;
            let api_server = ApiServer::bind(api_cfg, store.clone(), Arc::clone(&hub)).await?;

            let shutdown = CancellationToken::new();
            let sig_handle = tokio::spawn(signal_server.run(shutdown.clone()));
            let rel_handle = tokio::spawn(relay_server.run(shutdown.clone()));
            let api_handle = tokio::spawn(api_server.run(shutdown.clone()));

            let flush_hub = Arc::clone(&hub);
            let flush_store = store.clone();
            let flush_shutdown = shutdown.clone();
            let flush_handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(PRESENCE_FLUSH_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await; // consume initial immediate tick
                loop {
                    tokio::select! {
                        () = flush_shutdown.cancelled() => break,
                        _ = ticker.tick() => {
                            flush_runtime_state(&flush_hub, &flush_store).await;
                        }
                    }
                }
            });

            wait_for_shutdown_signal().await;

            // Phase A: Ingress stop & active relay abort (bounded <= 2s)
            info!("shutdown signal received: Phase A stopping ingress and aborting active relays");
            shutdown.cancel();

            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = sig_handle.await;
                let _ = rel_handle.await;
                let _ = api_handle.await;
                let _ = flush_handle.await;
            })
            .await;

            // Phase B: Final persistence flush & WAL checkpoint (bounded <= 5s)
            info!("Phase B flushing pending presence & relay audits and running WAL checkpoint");
            let phase_b = tokio::time::timeout(Duration::from_secs(5), async {
                flush_runtime_state(&hub, &store).await;
                match store.wal_checkpoint_truncate().await {
                    Ok(report) => {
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
                    Err(err) => {
                        warn!(error = %err, "WAL checkpoint(TRUNCATE) failed during shutdown");
                    }
                }
                store.close().await;
            })
            .await;

            if phase_b.is_err() {
                warn!("Phase B persistence flush exceeded 5s shutdown budget");
            }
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
