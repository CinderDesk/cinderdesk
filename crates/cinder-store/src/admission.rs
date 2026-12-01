use crate::Store;
use crate::models::{AdmissionSnapshot, AdmissionTokenRecord};
use cinder_core::{
    AdmissionDecision, AdmissionHook, AdmissionPolicyMode, AllowedCredentialKind,
    ConnectionRequestContext, PeerBinding, RevalidationRequest, Role, VerifiedUserToken,
    hash_token_sha256,
};
use time::OffsetDateTime;
use tracing::warn;

/// Database-backed fail-closed signaling and relay admission engine (P2-3, hardened in F05).
///
/// Evaluates the full 3D truth table against a SINGLE consistent database read snapshot
/// (`BEGIN DEFERRED` on SQLite WAL, `REPEATABLE READ READ ONLY` on PostgreSQL):
/// 1. Target device status (`approved` vs `pending` / `blocked` / missing) + optional immutable binding.
/// 2. Server policy mode (`open` / `authenticated_only` / `strict_acl`).
/// 3. Live caller credentials (client bearer token revocation/expiry, account active/token_version,
///    `must_change_password` gate for password tokens, OIDC identity/provider liveness, fresh live role,
///    device ownership, and `device_group_acls` direct/group memberships).
///
/// Any storage error or corrupt setting fails closed (`AdmissionDecision::Deny`).
#[derive(Clone)]
pub struct PolicyAdmissionHook {
    store: Store,
}

impl std::fmt::Debug for PolicyAdmissionHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyAdmissionHook")
            .field("engine", &self.store.engine_name())
            .finish()
    }
}

impl PolicyAdmissionHook {
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    fn verify_token_record(
        rec: AdmissionTokenRecord,
        expected: Option<&VerifiedUserToken>,
        now: OffsetDateTime,
    ) -> Result<VerifiedUserToken, &'static str> {
        if rec.token_revoked {
            return Err("Access token has been revoked");
        }
        if let Some(exp) = rec.token_expires_at
            && exp <= now
        {
            return Err("Access token has expired");
        }
        if !rec.user_is_active {
            return Err("Account has been disabled");
        }
        if rec.auth_method == "password" && rec.user_must_change_password {
            return Err("Password change required before connecting");
        }
        if rec.auth_method == "oidc" && !rec.oidc_identity_alive {
            return Err("OIDC identity or provider is disabled");
        }
        if rec.client_kind == "webclient" {
            if rec.session_family_id.is_none() || !rec.session_family_alive {
                return Err("Web session family has been revoked or expired");
            }
            if rec.bound_target_device_id.is_none() || rec.bound_target_binding_version.is_none() {
                return Err("Invalid web client target device binding");
            }
        }
        if let Some(prev) = expected
            && (rec.user_id != prev.user_id
                || rec.user_token_version != prev.token_version
                || rec.oidc_identity_id != prev.oidc_identity_id
                || rec.client_kind != prev.client_kind
                || rec.session_family_id != prev.session_family_id
                || rec.bound_target_device_id != prev.bound_target_device_id
                || rec.bound_target_binding_version != prev.bound_target_binding_version)
        {
            return Err("Session credentials have been revoked");
        }
        let Some(role) = Role::parse(&rec.user_role) else {
            return Err("Invalid account role");
        };
        Ok(VerifiedUserToken {
            user_id: rec.user_id,
            token_id: rec.token_id,
            token_version: rec.user_token_version,
            role,
            oidc_identity_id: rec.oidc_identity_id,
            oidc_provider_id: rec.oidc_provider_id,
            token_expires_at: rec.token_expires_at,
            reported_peer_id: rec.reported_peer_id,
            client_kind: rec.client_kind,
            session_family_id: rec.session_family_id,
            bound_target_device_id: rec.bound_target_device_id,
            bound_target_binding_version: rec.bound_target_binding_version,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_snapshot(
        target_peer_id: &str,
        expected_binding: Option<&PeerBinding>,
        expected_caller: Option<&VerifiedUserToken>,
        token_expected: bool,
        allowed_credential_kind: Option<AllowedCredentialKind>,
        missing_token_reason: &'static str,
        snapshot: AdmissionSnapshot,
        now: OffsetDateTime,
    ) -> AdmissionDecision {
        let verified_caller = if token_expected {
            let Some(rec) = snapshot.token_record else {
                return AdmissionDecision::Deny {
                    reason: missing_token_reason.to_owned(),
                };
            };
            match Self::verify_token_record(rec, expected_caller, now) {
                Ok(vc) => Some(vc),
                Err(reason) => {
                    return AdmissionDecision::Deny {
                        reason: reason.to_owned(),
                    };
                }
            }
        } else {
            None
        };

        // Audit #01: Enforce signaling-channel credential isolation BEFORE evaluating device/policy.
        // A browser `webclient` token MUST NEVER authenticate native TCP/UDP `PunchHoleRequest` or
        // `RequestRelay`, and a `/ws/id` request MUST always carry a `webclient` token.
        if let Some(kind) = allowed_credential_kind {
            match kind {
                AllowedCredentialKind::NativeOnly => {
                    if verified_caller
                        .as_ref()
                        .is_some_and(VerifiedUserToken::is_webclient)
                    {
                        return AdmissionDecision::Deny {
                            reason: "Web client token is not valid on native signaling".to_owned(),
                        };
                    }
                }
                AllowedCredentialKind::WebClientOnly => {
                    if !verified_caller
                        .as_ref()
                        .is_some_and(VerifiedUserToken::is_webclient)
                    {
                        return AdmissionDecision::Deny {
                            reason: "Web client token required".to_owned(),
                        };
                    }
                }
            }
        }

        let Some(device) = snapshot.device else {
            return AdmissionDecision::Deny {
                reason: "Target device is not registered".to_owned(),
            };
        };

        if let Some(binding) = expected_binding
            && (device.id != binding.device_id
                || device.peer_id_binding_version != binding.binding_version)
        {
            return AdmissionDecision::Deny {
                reason: "Target device identity binding changed".to_owned(),
            };
        }

        match device.status.as_str() {
            "approved" => {}
            "pending" => {
                return AdmissionDecision::Deny {
                    reason: "Target device is pending administrator approval".to_owned(),
                };
            }
            "blocked" => {
                return AdmissionDecision::Deny {
                    reason: "Target device is blocked by administrator".to_owned(),
                };
            }
            other => {
                warn!(%target_peer_id, status = %other, "fail-closed admission deny: unrecognized device status");
                return AdmissionDecision::Deny {
                    reason: "Target device is not approved".to_owned(),
                };
            }
        }

        // P3-2 Unified Web Client Permission Table:
        // Regardless of native `admission.policy_mode` (`open`, `authenticated_only`, or
        // `strict_acl`), browser Web Client tokens (`client_kind = 'webclient'`) MUST always
        // match their HTTP-issued immutable target device binding AND satisfy strict ACL
        // (`admin` / `operator` / device owner / `device_group_acls`).
        if let Some(ref vc) = verified_caller
            && vc.is_webclient()
        {
            if vc.bound_target_device_id.as_deref() != Some(device.id.as_str())
                || vc.bound_target_binding_version != Some(device.peer_id_binding_version)
            {
                return AdmissionDecision::Deny {
                    reason: "Target device identity binding changed".to_owned(),
                };
            }
            let allowed = matches!(vc.role, Role::Admin | Role::Operator)
                || device.owner_user_id.as_deref() == Some(vc.user_id.as_str())
                || snapshot.has_device_acl;
            if allowed {
                return AdmissionDecision::Allow { verified_caller };
            }
            return AdmissionDecision::Deny {
                reason: "Access denied by device ACL policy".to_owned(),
            };
        }

        match snapshot.policy_mode {
            AdmissionPolicyMode::Open => AdmissionDecision::Allow { verified_caller },
            AdmissionPolicyMode::AuthenticatedOnly => {
                if verified_caller.is_some() {
                    AdmissionDecision::Allow { verified_caller }
                } else {
                    AdmissionDecision::Deny {
                        reason: "Authentication required by server policy".to_owned(),
                    }
                }
            }
            AdmissionPolicyMode::StrictAcl => {
                let Some(vc) = verified_caller else {
                    return AdmissionDecision::Deny {
                        reason: "Authentication and device ACL required".to_owned(),
                    };
                };
                if matches!(vc.role, Role::Admin | Role::Operator) {
                    return AdmissionDecision::Allow {
                        verified_caller: Some(vc),
                    };
                }
                if device.owner_user_id.as_deref() == Some(vc.user_id.as_str()) {
                    return AdmissionDecision::Allow {
                        verified_caller: Some(vc),
                    };
                }
                if snapshot.has_device_acl {
                    return AdmissionDecision::Allow {
                        verified_caller: Some(vc),
                    };
                }
                AdmissionDecision::Deny {
                    reason: "Access denied by device ACL policy".to_owned(),
                }
            }
        }
    }
    /// Revalidates an active relay session against current DB policy/device/credential state,
    /// returning `Err(StoreError)` on transient DB read errors so callers can preserve live
    /// sessions and retry instead of mass-disconnecting the fleet on brief DB jitter (R2-P0-04).
    pub async fn revalidate_active_session(
        &self,
        req: &RevalidationRequest,
    ) -> Result<AdmissionDecision, crate::StoreError> {
        let entry_now = OffsetDateTime::now_utc();
        if let Some(prev) = req.verified_caller.as_ref()
            && let Some(exp) = prev.token_expires_at
            && exp <= entry_now
        {
            return Ok(AdmissionDecision::Deny {
                reason: "Access token has expired".to_owned(),
            });
        }

        let token_id = req
            .verified_caller
            .as_ref()
            .map(|prev| prev.token_id.as_str());
        let snapshot = self
            .store
            .load_admission_snapshot(&req.target_peer_id, None, token_id)
            .await?;

        // R02: Preserve fast entry rejection above while re-checking expiry against fresh
        // current time immediately before allowing direct signaling or relay pairing.
        let decision_now = OffsetDateTime::now_utc();
        Ok(Self::evaluate_snapshot(
            &req.target_peer_id,
            req.target_binding.as_ref(),
            req.verified_caller.as_ref(),
            req.verified_caller.is_some(),
            None,
            "Access token is no longer valid",
            snapshot,
            decision_now,
        ))
    }
}

impl AdmissionHook for PolicyAdmissionHook {
    async fn admit(&self, ctx: &ConnectionRequestContext) -> AdmissionDecision {
        let token_hash = ctx
            .token
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(hash_token_sha256);

        let snapshot = match self
            .store
            .load_admission_snapshot(&ctx.target_peer_id, token_hash.as_deref(), None)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, target_peer_id = %ctx.target_peer_id, "fail-closed admission deny: snapshot read failed");
                return AdmissionDecision::Deny {
                    reason: "Admission verification unavailable".to_owned(),
                };
            }
        };

        // R02: Re-sample current wall-clock time AFTER the database snapshot read completes
        // so credentials that crossed `expires_at` while waiting on pool/snapshot are denied.
        let decision_now = OffsetDateTime::now_utc();
        Self::evaluate_snapshot(
            &ctx.target_peer_id,
            None,
            None,
            token_hash.is_some(),
            Some(ctx.allowed_credential_kind),
            "Invalid or expired access token",
            snapshot,
            decision_now,
        )
    }

    async fn revalidate_principal(&self, req: &RevalidationRequest) -> AdmissionDecision {
        match self.revalidate_active_session(req).await {
            Ok(decision) => decision,
            Err(err) => {
                warn!(error = %err, target_peer_id = %req.target_peer_id, "fail-closed revalidation deny: snapshot read failed");
                AdmissionDecision::Deny {
                    reason: "Admission revalidation unavailable".to_owned(),
                }
            }
        }
    }
}
