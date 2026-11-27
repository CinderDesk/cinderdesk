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
    ReadGroups,
    ManageGroups,
    ReadSessions,
    KickSession,
    ReadAudits,
    ManageOwnAb,
    ReadSetup,
    ManageSettings,
}

/// Explicit numeric device ACL permission level (`ro=1 < rw=2 < full=3`).
/// Never compare raw text strings alphabetically (`"full" < "ro" < "rw"` would invert semantics!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceAclPermission {
    #[default]
    None = 0,
    Ro = 1,
    Rw = 2,
    Full = 3,
}

impl DeviceAclPermission {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ro" => Some(Self::Ro),
            "rw" => Some(Self::Rw),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ro => "ro",
            Self::Rw => "rw",
            Self::Full => "full",
        }
    }

    #[must_use]
    pub const fn level(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_level(level: i64) -> Self {
        match level {
            1 => Self::Ro,
            2 => Self::Rw,
            3.. => Self::Full,
            _ => Self::None,
        }
    }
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
                    | AdminAction::ReadGroups
                    | AdminAction::ReadSessions
                    | AdminAction::KickSession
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
        assert!(authz.authorize(&admin, AdminAction::ReadGroups));
        assert!(authz.authorize(&admin, AdminAction::ManageGroups));
        assert!(authz.authorize(&admin, AdminAction::DeleteDevice));
        assert!(authz.authorize(&admin, AdminAction::ManageSettings));

        assert!(authz.authorize(&op, AdminAction::WriteDevice));
        assert!(authz.authorize(&op, AdminAction::ReadGroups));
        assert!(!authz.authorize(&op, AdminAction::ManageGroups));
        assert!(authz.authorize(&op, AdminAction::ReadSessions));
        assert!(authz.authorize(&op, AdminAction::KickSession));
        assert!(!authz.authorize(&op, AdminAction::WriteUsers));
        assert!(!authz.authorize(&op, AdminAction::DeleteDevice));
        assert!(!authz.authorize(&op, AdminAction::ManageSettings));

        assert!(authz.authorize(&user, AdminAction::ManageOwnAb));
        assert!(authz.authorize(&user, AdminAction::ReadFleet));
        assert!(!authz.authorize(&user, AdminAction::WriteDevice));
        assert!(!authz.authorize(&user, AdminAction::ReadUsers));
        assert!(!authz.authorize(&user, AdminAction::ReadGroups));
        assert!(!authz.authorize(&user, AdminAction::ManageGroups));
        assert!(!authz.authorize(&user, AdminAction::ReadSessions));
        assert!(!authz.authorize(&user, AdminAction::KickSession));
        assert!(!authz.authorize(&user, AdminAction::ReadAudits));
        assert!(!authz.authorize(&user, AdminAction::ManageSettings));

        assert!(DeviceAclPermission::None < DeviceAclPermission::Ro);
        assert!(DeviceAclPermission::Ro < DeviceAclPermission::Rw);
        assert!(DeviceAclPermission::Rw < DeviceAclPermission::Full);
        assert_eq!(
            DeviceAclPermission::from_level(3),
            DeviceAclPermission::Full
        );
    }
}
