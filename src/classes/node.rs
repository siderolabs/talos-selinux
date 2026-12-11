use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `node` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NodePermissions {
    /// Receive packets from this node (network address); the source is the packet's peer
    /// label (labeled networking only).
    RecvFrom,
    /// Send packets to this node (network address); the source is the packet's peer label
    /// (labeled networking only).
    SendTo,
}

impl Display for NodePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodePermissions::RecvFrom => write!(f, "recvfrom"),
            NodePermissions::SendTo => write!(f, "sendto"),
        }
    }
}

impl PermissionSet for NodePermissions {
    const CLASS: ObjectClass = ObjectClass::Node;
}
