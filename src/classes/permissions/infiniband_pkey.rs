use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `infiniband_pkey` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum InfinibandPkeyPermissions {
    /// Use an InfiniBand partition key (pkey) on a subnet.
    Access,
}

impl Display for InfinibandPkeyPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InfinibandPkeyPermissions::Access => write!(f, "access"),
        }
    }
}

impl PermissionSet for InfinibandPkeyPermissions {
    const CLASS: ObjectClass = ObjectClass::InfinibandPkey;
}
