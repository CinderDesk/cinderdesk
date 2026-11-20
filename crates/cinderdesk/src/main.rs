#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use cinder_api::{ApiServer, ApiState};
use cinder_core::{
    AllowAllHook, ApiConfig, MasterKey, RelayConfig, RuntimeHub, ServerKeys, ServerSetupInfo,
    SignalConfig, hash_password,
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
) -> Result<(SqliteStore, MasterKey), Box<dyn std::error::Error>> {
    let db_path = storage.resolved_db_path();
    // F06: Refuse to silently generate a fresh master key if an existing non-empty DB already exists.
    let existing_db = std::fs::metadata(&db_path)
        .map(|m| m.len() > 0)
        .unwrap_or(false);

    let (master_key, generated) = MasterKey::load_or_generate_checked(
        storage.master_key.as_deref(),
        &storage.data_dir,
        !existing_db,
    )?;
    if generated {
        let key_path = storage.data_dir.join("master.key");
        warn!(
            path = %key_path.display(),
            "generated new CinderDesk master encryption key (0600) — back up this file or set CINDER_MASTER_KEY; losing it makes encrypted DB columns unrecoverable"
        );
    }

    let envelope = master_key.db_envelope()?;
    let store = SqliteStore::connect_file(&db_path, envelope).await?;
    store.migrate().await?;
    // F06: Fail fast if the supplied MasterKey does not match the existing database's canary/ciphertexts.
    store.verify_or_init_master_key_canary().await?;
    info!(db_path = %db_path.display(), "SQLite store initialized and master key verified");
    Ok((store, master_key))
}

async fn flush_completed_sessions(hub: &RuntimeHub, store: &SqliteStore) -> Result<usize, String> {
    let pending = hub.pending_completed_sessions();
    if pending.is_empty() {
        return Ok(0);
    }
    let mut persisted = 0usize;
    let mut first_err: Option<String> = None;
    for session in &pending {
        match store.record_completed_relay_session(session).await {
            Ok(()) => {
                // F05: Only dequeue after durable DB commit succeeds.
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

async fn flush_runtime_state(hub: &RuntimeHub, store: &SqliteStore) -> Result<(), String> {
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
                // F11: Re-queue failed peer IDs so silent devices are retried on the next flush.
                let failed_ids: Vec<String> =
                    dirty_presence.iter().map(|(id, _, _)| id.clone()).collect();
                hub.requeue_dirty_presence(&failed_ids);
                warn!(
                    error = %err,
                    count = dirty_presence.len(),
                    "failed to flush peer presence batch; requeued for next cycle"
                );
            }
        }
    }

    flush_completed_sessions(hub, store).await.map(|_| ())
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
            let (store, _) = open_and_migrate_store(&storage).await?;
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
                let (store, _) = open_and_migrate_store(&storage).await?;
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
            let (store, _) = open_and_migrate_store(&storage).await?;
            let summary = store.import_hbbs_sqlite(&source, overwrite_pk).await?;
            store.close().await;
            println!(
                "Import complete from {}: total={}, inserted={}, updated={}, renamed={}, skipped_unchanged={}, skipped_pk_conflict={}, skipped_identity_conflict={}",
                source.display(),
                summary.total_rows,
                summary.inserted,
                summary.updated,
                summary.renamed,
                summary.skipped_unchanged,
                summary.skipped_pk_conflict,
                summary.skipped_identity_conflict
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
            allow_insecure_cookies,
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

            let (store, master_key) = open_and_migrate_store(&storage).await?;
            let jwt_signer = master_key.admin_jwt_signer()?;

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
            } else if let Some(ref host) = public_host {
                vec![format!("{host}:{relay_port}")]
            } else {
                Vec::new()
            };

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

            let hub = Arc::new(RuntimeHub::new());
            let peer_store = Arc::new(store.clone());
            let admission = Arc::new(AllowAllHook);
            let shutdown = CancellationToken::new();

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
                flush_ticker.tick().await; // consume initial immediate tick

                // M2-04: Drive UDP presence TTL expiry transitions continuously so live SSE
                // subscribers receive PeerOffline promptly without waiting for a snapshot poll.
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

            wait_for_shutdown_signal().await;

            // Phase A: Ingress stop & active relay abort (bounded <= 3s so RelayServer's 2s
            // SessionGuard drain finishes before Phase B final persistence flush).
            info!("shutdown signal received: Phase A stopping ingress and aborting active relays");
            shutdown.cancel();

            let mut phase_a_incomplete = false;
            match tokio::time::timeout(Duration::from_secs(3), async {
                let sig = sig_handle.await;
                let rel = rel_handle.await;
                let api = api_handle.await;
                let fl = flush_handle.await;
                (sig, rel, api, fl)
            })
            .await
            {
                Err(_) => {
                    phase_a_incomplete = true;
                    warn!(
                        "Phase A shutdown exceeded 3s budget before all ingress/relay tasks exited"
                    );
                }
                Ok((sig, rel, api, fl)) => {
                    if !matches!(sig, Ok(Ok(()))) {
                        phase_a_incomplete = true;
                        warn!(result = ?sig, "cinder-signal exited abnormally during shutdown");
                    }
                    if !matches!(rel, Ok(Ok(()))) {
                        phase_a_incomplete = true;
                        warn!(result = ?rel, "cinder-relay did not drain cleanly during shutdown");
                    }
                    if !matches!(api, Ok(Ok(()))) {
                        phase_a_incomplete = true;
                        warn!(result = ?api, "cinder-api exited abnormally during shutdown");
                    }
                    if fl.is_err() {
                        phase_a_incomplete = true;
                        warn!(result = ?fl, "background flush task panicked during shutdown");
                    }
                }
            }

            // Phase B: Final persistence flush (3s budget) separated from WAL checkpoint & close (2s budget)
            // so committed audits are never misreported as unpersisted if checkpoint/close is slow (F05).
            info!("Phase B flushing pending presence & relay audits and running WAL checkpoint");
            let flush_outcome =
                tokio::time::timeout(Duration::from_secs(3), flush_runtime_state(&hub, &store))
                    .await;

            let _ = tokio::time::timeout(Duration::from_secs(2), async {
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

            let remaining_audits = hub.pending_completed_sessions().len();
            match flush_outcome {
                Err(_) => Err(format!(
                    "Phase B persistence flush timed out ({remaining_audits} unpersisted relay audits remaining)"
                )
                .into()),
                Ok(Err(err)) => Err(format!(
                    "Phase B persistence flush failed ({remaining_audits} unpersisted relay audits remaining): {err}"
                )
                .into()),
                Ok(Ok(())) if remaining_audits > 0 || phase_a_incomplete => Err(format!(
                    "shutdown finished with incomplete drain (phase_a_incomplete={phase_a_incomplete}, remaining_audits={remaining_audits})"
                )
                .into()),
                Ok(Ok(())) => {
                    info!("Phase B shutdown complete");
                    Ok(())
                }
            }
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
