//! Consolidated integration test binary for `cinderdesk`.
//!
//! `p3_5_w5_stress_and_ha.rs` remains a standalone binary so its load, RSS, and
//! Admin Kick latency measurements are not perturbed by unrelated parallel tests.

mod backup_restore_drill;
mod live_ha_failover_drill;
mod p2_3_admission_and_relay;
mod p3_2_webclient_bridge;
mod signal_binding_identity;
