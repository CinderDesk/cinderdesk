use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Operator,
    User,
}

impl Role {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            "user" => Some(Self::User),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::User => "user",
        }
    }
}

/// Authenticated control-plane caller identity extracted from verified Admin JWT
/// and cross-checked against current `users.token_version` and `users.is_active`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub user_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub role: Role,
    pub token_version: i64,
}

impl Principal {
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }

    #[must_use]
    pub fn is_operator_or_admin(&self) -> bool {
        matches!(self.role, Role::Admin | Role::Operator)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAction {
    ReadOverview,
    ReadFleet,
    WriteDevice,
    DeleteDevice,
    ReadUsers,
    WriteUsers,
    ReadSessions,
    ReadAudits,
    ManageOwnAb,
    ReadSetup,
}

/// Pluggable RBAC authorization policy port (M2).
pub trait Authorizer: Send + Sync + 'static {
    fn authorize(&self, principal: &Principal, action: AdminAction) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultAuthorizer;

impl Authorizer for DefaultAuthorizer {
    fn authorize(&self, principal: &Principal, action: AdminAction) -> bool {
        match principal.role {
            Role::Admin => true,
            Role::Operator => matches!(
                action,
                AdminAction::ReadOverview
                    | AdminAction::ReadFleet
                    | AdminAction::WriteDevice
                    | AdminAction::ReadSessions
                    | AdminAction::ReadAudits
                    | AdminAction::ManageOwnAb
                    | AdminAction::ReadSetup
            ),
            Role::User => matches!(
                action,
                AdminAction::ReadOverview
                    | AdminAction::ReadFleet
                    | AdminAction::ManageOwnAb
                    | AdminAction::ReadSetup
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal_with(role: Role) -> Principal {
        Principal {
            user_id: "u1".to_owned(),
            username: "tester".to_owned(),
            display_name: None,
            email: None,
            role,
            token_version: 1,
        }
    }

    #[test]
    fn rbac_boundaries_match_role_matrix() {
        let authz = DefaultAuthorizer;
        let admin = principal_with(Role::Admin);
        let op = principal_with(Role::Operator);
        let user = principal_with(Role::User);

        assert!(authz.authorize(&admin, AdminAction::WriteUsers));
        assert!(authz.authorize(&admin, AdminAction::DeleteDevice));

        assert!(authz.authorize(&op, AdminAction::WriteDevice));
        assert!(authz.authorize(&op, AdminAction::ReadSessions));
        assert!(!authz.authorize(&op, AdminAction::WriteUsers));
        assert!(!authz.authorize(&op, AdminAction::DeleteDevice));

        assert!(authz.authorize(&user, AdminAction::ManageOwnAb));
        assert!(authz.authorize(&user, AdminAction::ReadFleet));
        assert!(!authz.authorize(&user, AdminAction::WriteDevice));
        assert!(!authz.authorize(&user, AdminAction::ReadUsers));
        assert!(!authz.authorize(&user, AdminAction::ReadAudits));
    }
}
