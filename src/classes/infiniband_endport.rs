use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `infiniband_endport` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum InfinibandEndportPermissions {
    /// Send subnet management packets on an InfiniBand end port (access to the SMI queue pair).
    ManageSubnet,
}

impl Display for InfinibandEndportPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InfinibandEndportPermissions::ManageSubnet => write!(f, "manage_subnet"),
        }
    }
}

impl PermissionSet for InfinibandEndportPermissions {
    const CLASS: ObjectClass = ObjectClass::InfinibandEndport;
}
