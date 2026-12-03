use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `io_uring` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum IoUringPermissions {
    OverrideCreds,
    SqPoll,
    Cmd,
    Allowed,
}

impl Display for IoUringPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoUringPermissions::OverrideCreds => write!(f, "override_creds"),
            IoUringPermissions::SqPoll => write!(f, "sqpoll"),
            IoUringPermissions::Cmd => write!(f, "cmd"),
            IoUringPermissions::Allowed => write!(f, "allowed"),
        }
    }
}

impl PermissionSet for IoUringPermissions {
    const CLASS: ObjectClass = ObjectClass::IoUring;
}
