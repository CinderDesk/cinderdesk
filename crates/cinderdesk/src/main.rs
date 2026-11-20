#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use cinder_core::{
    AllowAllHook, InMemoryPeerStore, RelayConfig, RuntimeHub, ServerKeys, SignalConfig,
};
use cinder_relay::RelayServer;
use cinder_signal::SignalServer;
use clap::{Parser, Subcommand};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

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

#[derive(Debug, Subcommand)]
enum Command {
    /// Start embedded hbbs (:21115, :21116) and hbbr (:21117) in one unified Tokio runtime
    Serve {
        /// Directory containing id_ed25519 / id_ed25519.pub (and future SQLite data)
        #[arg(long, env = "CINDER_DATA_DIR", default_value = ".")]
        data_dir: PathBuf,

        /// Bind IP address for signaling and relay listeners
        #[arg(long, env = "CINDER_BIND_IP", default_value_t = IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        bind_ip: IpAddr,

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
    },

    /// Generate or inspect libsodium-format id_ed25519 / id_ed25519.pub keypair
    Keygen {
        /// Directory where id_ed25519 and id_ed25519.pub are stored
        #[arg(long, env = "CINDER_DATA_DIR", default_value = ".")]
        data_dir: PathBuf,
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
        Command::Serve {
            data_dir,
            bind_ip,
            nat_port,
            rendezvous_port,
            relay_port,
            public_host,
            relay_servers,
            always_use_relay,
            relay_arrival_grace_ms,
        } => {
            let (keys, created) = ServerKeys::load_or_generate(&data_dir)?;
            info!(
                dir = %data_dir.display(),
                created,
                public_key = %keys.public_key_base64(),
                "loaded server identity key"
            );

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

            let hub = Arc::new(RuntimeHub::new());
            let peer_store = Arc::new(InMemoryPeerStore::new());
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

            let shutdown = CancellationToken::new();
            let sig_handle = tokio::spawn(signal_server.run(shutdown.clone()));
            let rel_handle = tokio::spawn(relay_server.run(shutdown.clone()));

            wait_for_shutdown_signal().await;

            // Phase A: Ingress stop & active relay abort (bounded <= 2s)
            info!("shutdown signal received: Phase A stopping ingress and aborting active relays");
            shutdown.cancel();

            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = sig_handle.await;
                let _ = rel_handle.await;
            })
            .await;

            // Phase B: Final summary / future persistence flush (bounded <= 5s)
            info!(
                completed_sessions = hub.completed_sessions().len(),
                "Phase B shutdown complete"
            );
            Ok(())
        }
    }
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
