use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `msg` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MsgPermissions {
    /// Enqueue a message on a System V message queue (`msgsnd(2)`).
    Send,
    /// Dequeue a message from a System V message queue (`msgrcv(2)`).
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
