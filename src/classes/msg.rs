use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `msg` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MsgPermissions {
    Send,
    Receive,
}

impl Display for MsgPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MsgPermissions::Send => write!(f, "send"),
            MsgPermissions::Receive => write!(f, "receive"),
        }
    }
}

impl PermissionSet for MsgPermissions {
    const CLASS: ObjectClass = ObjectClass::Msg;
}
