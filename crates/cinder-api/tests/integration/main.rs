//! Consolidated integration test binary for `cinder-api`.
//!
//! `sse_coalescing_bench.rs` remains a standalone binary because it installs a
//! process-global `metrics` recorder and asserts exact SSE DB query counts.

mod admin_api_integration;
mod client_api_integration;
mod p2_4_groups_acl_shared_ab;
mod p2_5_totp_and_oidc;
mod p2_6_audits_export_pruner;
mod p2_audit_remediation;
mod p2_reaudit_fixes;
mod p2_reaudit_round3_fixes;
mod p3_1_remediation;
