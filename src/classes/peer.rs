use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `peer` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PeerPermissions {
    /// Receive packets from a labeled peer (NetLabel or labeled IPsec); the target is the
    /// peer's label.
    Recv,
}

impl Display for PeerPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerPermissions::Recv => write!(f, "recv"),
        }
    }
}

impl PermissionSet for PeerPermissions {
    const CLASS: ObjectClass = ObjectClass::Peer;
}
