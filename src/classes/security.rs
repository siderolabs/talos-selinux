use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `security` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SecurityPermissions {
    ComputeAv,
    ComputeCreate,
    ComputeMember,
    CheckContext,
    LoadPolicy,
    ComputeRelabel,
    ComputeUser,
    SetEnforce,
    SetBool,
    SetSecParam,
    SetCheckReqProt,
    ReadPolicy,
    ValidateTrans,
}

impl Display for SecurityPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityPermissions::ComputeAv => write!(f, "compute_av"),
            SecurityPermissions::ComputeCreate => write!(f, "compute_create"),
            SecurityPermissions::ComputeMember => write!(f, "compute_member"),
            SecurityPermissions::CheckContext => write!(f, "check_context"),
            SecurityPermissions::LoadPolicy => write!(f, "load_policy"),
            SecurityPermissions::ComputeRelabel => write!(f, "compute_relabel"),
            SecurityPermissions::ComputeUser => write!(f, "compute_user"),
            SecurityPermissions::SetEnforce => write!(f, "setenforce"),
            SecurityPermissions::SetBool => write!(f, "setbool"),
            SecurityPermissions::SetSecParam => write!(f, "setsecparam"),
            SecurityPermissions::SetCheckReqProt => write!(f, "setcheckreqprot"),
            SecurityPermissions::ReadPolicy => write!(f, "read_policy"),
            SecurityPermissions::ValidateTrans => write!(f, "validate_trans"),
        }
    }
}

impl PermissionSet for SecurityPermissions {
    const CLASS: ObjectClass = ObjectClass::Security;
}
