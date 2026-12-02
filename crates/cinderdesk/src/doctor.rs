use cinder_core::{MasterKey, PublicKeyFileStatus, ServerKeys};
use cinder_store::{CanaryCheckStatus, PgLeaderLock, Store};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Clone)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: &'static str, // "ok" | "warn" | "fail"
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DoctorConfig<'a> {
    pub data_dir: &'a Path,
    pub database_url: String,
    pub master_key_env: Option<&'a str>,
    pub bind_ip: IpAddr,
    pub api_bind_ip: IpAddr,
    pub api_port: u16,
    pub nat_port: u16,
    pub rendezvous_port: u16,
    pub relay_port: u16,
    pub metrics_enabled: bool,
    pub metrics_bind_ip: IpAddr,
    pub metrics_port: u16,
    pub allow_insecure_cookies: bool,
    pub public_host: Option<&'a str>,
    pub stun_mode: cinder_core::StunMode,
    pub ice_servers: &'a [String],
    pub check_ports: bool,
    pub json_output: bool,
}

pub async fn run_doctor(cfg: DoctorConfig<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let mut checks = Vec::new();

    // 1. Data directory & permissions
    if cfg.data_dir.is_dir() {
        checks.push(DoctorCheck {
            name: "data_dir",
            status: "ok",
            detail: format!("directory exists: {}", cfg.data_dir.display()),
        });
    } else {
        checks.push(DoctorCheck {
            name: "data_dir",
            status: "fail",
            detail: format!("directory does not exist: {}", cfg.data_dir.display()),
        });
    }

    // 2. Ed25519 identity keypair & permissions
    let key_priv = cfg.data_dir.join("id_ed25519");
    if key_priv.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&key_priv) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    checks.push(DoctorCheck {
                        name: "id_ed25519_perms",
                        status: "warn",
                        detail: format!(
                            "{} has permissive mode {:04o} (recommended 0600)",
                            key_priv.display(),
                            mode
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "id_ed25519_perms",
                        status: "ok",
                        detail: format!("mode {:04o}", mode),
                    });
                }
            }
        }
        // N08 / S6a: Strictly read-only identity key load — never writes or modifies
        // `id_ed25519.pub`, and verifies existing `.pub` content matches the private key.
        match ServerKeys::load_readonly_verified(cfg.data_dir) {
            Ok((keys, PublicKeyFileStatus::Matched)) => checks.push(DoctorCheck {
                name: "identity_key",
                status: "ok",
                detail: format!("valid Ed25519 keypair (pub={})", keys.public_key_base64()),
            }),
            Ok((keys, PublicKeyFileStatus::Missing)) => checks.push(DoctorCheck {
                name: "identity_key",
                status: "warn",
                detail: format!(
                    "valid private key (pub={}), but id_ed25519.pub is missing (not written by read-only doctor; will regenerate on serve/keygen)",
                    keys.public_key_base64()
                ),
            }),
            Ok((_keys, PublicKeyFileStatus::Mismatch { expected, actual })) => {
                checks.push(DoctorCheck {
                    name: "identity_key",
                    status: "fail",
                    detail: format!(
                        "id_ed25519.pub does not match id_ed25519 private key (expected={expected}, found={actual})"
                    ),
                });
            }
            Ok((_keys, PublicKeyFileStatus::Corrupted(reason))) => checks.push(DoctorCheck {
                name: "identity_key",
                status: "fail",
                detail: format!("id_ed25519.pub is corrupted: {reason}"),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "identity_key",
                status: "fail",
                detail: format!("invalid id_ed25519 keypair: {err}"),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "identity_key",
            status: "warn",
            detail: format!(
                "{} not yet created (will auto-generate on first serve or keygen)",
                key_priv.display()
            ),
        });
    }

    // 3. Master key & permissions
    let master_key_env = cfg.master_key_env.map(str::trim).filter(|s| !s.is_empty());
    let master_file = cfg.data_dir.join("master.key");
    if master_key_env.is_none() && master_file.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&master_file) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    checks.push(DoctorCheck {
                        name: "master_key_perms",
                        status: "warn",
                        detail: format!(
                            "{} has permissive mode {:04o} (recommended 0600)",
                            master_file.display(),
                            mode
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "master_key_perms",
                        status: "ok",
                        detail: format!("mode {:04o}", mode),
                    });
                }
            }
        }
    }

    let master_key_res = MasterKey::load_or_generate_checked(master_key_env, cfg.data_dir, false);
    let loaded_envelope = match &master_key_res {
        Ok((k, _)) => match k.db_envelope() {
            Ok(env) => {
                checks.push(DoctorCheck {
                    name: "master_key",
                    status: "ok",
                    detail: if master_key_env.is_some() {
                        "loaded from CINDER_MASTER_KEY".to_owned()
                    } else {
                        format!("loaded from {}", master_file.display())
                    },
                });
                Some(env)
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "master_key",
                    status: "fail",
                    detail: format!("failed to derive crypto envelope: {err}"),
                });
                None
            }
        },
        Err(err) => {
            // If CINDER_MASTER_KEY was explicitly provided or master.key exists on disk but is invalid/unreadable,
            // that is a hard failure; only a brand-new uninitialized directory without a key yet is a warning.
            let explicit_or_present = cfg.master_key_env.is_some() || master_file.exists();
            checks.push(DoctorCheck {
                name: "master_key",
                status: if explicit_or_present { "fail" } else { "warn" },
                detail: if explicit_or_present {
                    format!("invalid or unreadable master key: {err}")
                } else {
                    format!(
                        "{} not initialized yet (will auto-generate on first serve if DB is empty)",
                        master_file.display()
                    )
                },
            });
            None
        }
    };

    // 4. Strictly read-only database connectivity, canary verification & PG leader lock probe (N08).
    // Never creates a SQLite file, never enables WAL, never runs migrations, never writes rows.
    let is_pg = cfg.database_url.starts_with("postgres://")
        || cfg.database_url.starts_with("postgresql://");
    let engine_name = if is_pg { "postgres" } else { "sqlite" };

    match Store::verify_master_key_canary_readonly(&cfg.database_url, loaded_envelope.as_ref())
        .await
    {
        Ok(CanaryCheckStatus::Verified) => {
            checks.push(DoctorCheck {
                name: "database_connectivity",
                status: "ok",
                detail: format!("connected read-only ({engine_name} engine)"),
            });
            checks.push(DoctorCheck {
                name: "master_key_canary",
                status: "ok",
                detail: "master key successfully decrypted stored database canary".to_owned(),
            });
        }
        Ok(CanaryCheckStatus::Uninitialized) => {
            let sqlite_exists = if is_pg {
                false
            } else {
                let p = cfg
                    .database_url
                    .strip_prefix("sqlite://")
                    .or_else(|| cfg.database_url.strip_prefix("sqlite:"))
                    .unwrap_or(&cfg.database_url);
                std::fs::metadata(p)
                    .map(|m| m.is_file() && m.len() > 0)
                    .unwrap_or(false)
            };
            checks.push(DoctorCheck {
                name: "database_connectivity",
                status: "ok",
                detail: if is_pg {
                    "connected to PostgreSQL (schema not initialized yet; will migrate on first serve)".to_owned()
                } else if sqlite_exists {
                    "opened existing SQLite database read-only (schema not initialized yet)".to_owned()
                } else {
                    "SQLite database not created yet (no files written; will initialize on first serve)".to_owned()
                },
            });
            if !is_pg && sqlite_exists && loaded_envelope.is_none() {
                checks.push(DoctorCheck {
                    name: "master_key_canary",
                    status: "fail",
                    detail: "non-empty SQLite database exists without a valid master key (first serve will refuse auto-generation)".to_owned(),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "master_key_canary",
                    status: "ok",
                    detail: "no canary initialized yet (fresh database)".to_owned(),
                });
            }
        }
        Ok(CanaryCheckStatus::MissingMasterKey) => {
            checks.push(DoctorCheck {
                name: "database_connectivity",
                status: "ok",
                detail: format!("connected read-only ({engine_name} engine)"),
            });
            checks.push(DoctorCheck {
                name: "master_key_canary",
                status: "fail",
                detail: "existing database contains encrypted canary/secrets, but no valid master key is configured".to_owned(),
            });
        }
        Ok(CanaryCheckStatus::Mismatch(reason)) => {
            checks.push(DoctorCheck {
                name: "database_connectivity",
                status: "ok",
                detail: format!("connected read-only ({engine_name} engine)"),
            });
            checks.push(DoctorCheck {
                name: "master_key_canary",
                status: "fail",
                detail: reason,
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "database_connectivity",
                status: "fail",
                detail: format!("failed to connect read-only to {engine_name} database: {err}"),
            });
        }
    }

    if is_pg {
        match PgLeaderLock::probe(&cfg.database_url).await {
            Ok(true) => checks.push(DoctorCheck {
                name: "pg_leader_lock",
                status: "ok",
                detail: "advisory leader lock is currently available".to_owned(),
            }),
            Ok(false) => checks.push(DoctorCheck {
                name: "pg_leader_lock",
                status: "warn",
                detail:
                    "advisory leader lock is currently held by another active CinderDesk instance"
                        .to_owned(),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "pg_leader_lock",
                status: "fail",
                detail: format!("failed to probe PG advisory lock: {err}"),
            }),
        }
    }

    // 5. TLS / Security posture check
    if !cfg.api_bind_ip.is_loopback() && cfg.allow_insecure_cookies {
        checks.push(DoctorCheck {
            name: "tls_posture",
            status: "warn",
            detail: format!(
                "API bound to non-loopback {} with allow_insecure_cookies=true (dev/LAN only)",
                cfg.api_bind_ip
            ),
        });
    } else if !cfg.api_bind_ip.is_loopback() {
        checks.push(DoctorCheck {
            name: "tls_posture",
            status: "warn",
            detail: format!(
                "API bound to non-loopback {} (ensure HTTPS reverse proxy terminates TLS)",
                cfg.api_bind_ip
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "tls_posture",
            status: "ok",
            detail: format!(
                "API bound strictly to loopback {}:{}",
                cfg.api_bind_ip, cfg.api_port
            ),
        });
    }

    // 6. Listener config conflict check (S6b) + optional live port probes
    let mut tcp_listeners: Vec<(&'static str, SocketAddr)> = vec![
        ("port_nat_tcp", SocketAddr::new(cfg.bind_ip, cfg.nat_port)),
        (
            "port_signal_tcp",
            SocketAddr::new(cfg.bind_ip, cfg.rendezvous_port),
        ),
        (
            "port_relay_tcp",
            SocketAddr::new(cfg.bind_ip, cfg.relay_port),
        ),
        (
            "port_api_tcp",
            SocketAddr::new(cfg.api_bind_ip, cfg.api_port),
        ),
    ];
    if cfg.metrics_enabled {
        tcp_listeners.push((
            "port_metrics_tcp",
            SocketAddr::new(cfg.metrics_bind_ip, cfg.metrics_port),
        ));
    }

    let mut tcp_conflicts = Vec::new();
    for i in 0..tcp_listeners.len() {
        for j in (i + 1)..tcp_listeners.len() {
            let (name_a, addr_a) = tcp_listeners[i];
            let (name_b, addr_b) = tcp_listeners[j];
            if tcp_addrs_conflict(addr_a, addr_b) {
                tcp_conflicts.push(format!(
                    "{name_a} ({addr_a}) conflicts with {name_b} ({addr_b})"
                ));
            }
        }
    }
    if tcp_conflicts.is_empty() {
        checks.push(DoctorCheck {
            name: "port_config_conflicts",
            status: "ok",
            detail: "no conflicting TCP listener addresses configured".to_owned(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "port_config_conflicts",
            status: "fail",
            detail: format!("conflicting TCP listeners: {}", tcp_conflicts.join("; ")),
        });
    }

    if cfg.check_ports {
        // Hold bound TCP listeners across the probe loop so simultaneous-bind conflicts
        // (including dual-stack/wildcard overlaps) are caught by the OS kernel as well (S6b),
        // while still allowing legitimate same-port TCP+UDP (`port_signal_tcp` + `port_signal_udp`).
        let mut held_tcp: Vec<TcpListener> = Vec::new();
        for (name, addr) in tcp_listeners {
            probe_tcp(&mut checks, &mut held_tcp, name, addr).await;
        }
        probe_udp(
            &mut checks,
            "port_signal_udp",
            SocketAddr::new(cfg.bind_ip, cfg.rendezvous_port),
        )
        .await;
        drop(held_tcp);
    }

    match cinder_core::resolve_effective_ice_servers(
        cfg.stun_mode,
        cfg.public_host,
        cfg.rendezvous_port,
        cfg.ice_servers,
    ) {
        Ok(servers) => {
            let redacted: Vec<String> = servers
                .iter()
                .map(|u| cinder_core::redact_ice_server_url(u))
                .collect();
            let detail = if redacted.is_empty() {
                format!("mode={} (no STUN/ICE servers advertised)", cfg.stun_mode)
            } else {
                format!("mode={}, servers=[{}]", cfg.stun_mode, redacted.join(", "))
            };
            checks.push(DoctorCheck {
                name: "stun_config",
                status: "ok",
                detail,
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "stun_config",
                status: "fail",
                detail: err.to_string(),
            });
        }
    }

    let failed = checks.iter().filter(|c| c.status == "fail").count();
    let warned = checks.iter().filter(|c| c.status == "warn").count();

    if cfg.json_output {
        let items: Vec<_> = checks
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "status": c.status,
                    "detail": c.detail,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "healthy": failed == 0,
                "failed": failed,
                "warnings": warned,
                "checks": items,
            }))?
        );
    } else {
        for c in &checks {
            let tag = match c.status {
                "ok" => "[ OK ]",
                "warn" => "[WARN]",
                _ => "[FAIL]",
            };
            println!("{tag} {:22} {}", c.name, c.detail);
        }
        println!("\nSummary: {} failed, {} warning(s)", failed, warned);
    }

    if failed > 0 {
        Err(format!("cinderdesk doctor detected {failed} failing check(s)").into())
    } else {
        Ok(())
    }
}

fn tcp_addrs_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(ia), IpAddr::V4(ib)) => ia == ib || ia.is_unspecified() || ib.is_unspecified(),
        (IpAddr::V6(ia), IpAddr::V6(ib)) => ia == ib || ia.is_unspecified() || ib.is_unspecified(),
        (IpAddr::V4(_), IpAddr::V6(ib)) => ib.is_unspecified(),
        (IpAddr::V6(ia), IpAddr::V4(_)) => ia.is_unspecified(),
    }
}

async fn probe_tcp(
    checks: &mut Vec<DoctorCheck>,
    held: &mut Vec<TcpListener>,
    name: &'static str,
    addr: SocketAddr,
) {
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            held.push(listener);
            checks.push(DoctorCheck {
                name,
                status: "ok",
                detail: format!("{addr} available"),
            });
        }
        Err(err) => checks.push(DoctorCheck {
            name,
            status: "fail",
            detail: format!(
                "{addr} in use or unavailable ({err}; pass --skip-port-checks when checking an already-running node)"
            ),
        }),
    }
}

async fn probe_udp(checks: &mut Vec<DoctorCheck>, name: &'static str, addr: SocketAddr) {
    match UdpSocket::bind(addr).await {
        Ok(sock) => {
            drop(sock);
            checks.push(DoctorCheck {
                name,
                status: "ok",
                detail: format!("{addr} available"),
            });
        }
        Err(err) => checks.push(DoctorCheck {
            name,
            status: "fail",
            detail: format!(
                "{addr} in use or unavailable ({err}; pass --skip-port-checks when checking an already-running node)"
            ),
        }),
    }
}
