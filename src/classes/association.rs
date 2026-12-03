use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `association` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum AssociationPermissions {
    SendTo,
    RecvFrom,
    SetContext,
    PolMatch,
}

impl Display for AssociationPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssociationPermissions::SendTo => write!(f, "sendto"),
            AssociationPermissions::RecvFrom => write!(f, "recvfrom"),
            AssociationPermissions::SetContext => write!(f, "setcontext"),
            AssociationPermissions::PolMatch => write!(f, "polmatch"),
        }
    }
}

impl PermissionSet for AssociationPermissions {
    const CLASS: ObjectClass = ObjectClass::Association;
}
