use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `packet` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PacketPermissions {
    Send,
    Recv,
    RelabelTo,
    ForwardIn,
    ForwardOut,
}

impl Display for PacketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacketPermissions::Send => write!(f, "send"),
            PacketPermissions::Recv => write!(f, "recv"),
            PacketPermissions::RelabelTo => write!(f, "relabelto"),
            PacketPermissions::ForwardIn => write!(f, "forward_in"),
            PacketPermissions::ForwardOut => write!(f, "forward_out"),
        }
    }
}

impl PermissionSet for PacketPermissions {
    const CLASS: ObjectClass = ObjectClass::Packet;
}
