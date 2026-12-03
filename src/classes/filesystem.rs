use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `filesystem` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum FilesystemPermissions {
    Mount,
    Remount,
    Unmount,
    GetAttr,
    RelabelFrom,
    RelabelTo,
    Associate,
    QuotaMod,
    QuotaGet,
    Watch,
}

impl Display for FilesystemPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilesystemPermissions::Mount => write!(f, "mount"),
            FilesystemPermissions::Remount => write!(f, "remount"),
            FilesystemPermissions::Unmount => write!(f, "unmount"),
            FilesystemPermissions::GetAttr => write!(f, "getattr"),
            FilesystemPermissions::RelabelFrom => write!(f, "relabelfrom"),
            FilesystemPermissions::RelabelTo => write!(f, "relabelto"),
            FilesystemPermissions::Associate => write!(f, "associate"),
            FilesystemPermissions::QuotaMod => write!(f, "quotamod"),
            FilesystemPermissions::QuotaGet => write!(f, "quotaget"),
            FilesystemPermissions::Watch => write!(f, "watch"),
        }
    }
}

impl PermissionSet for FilesystemPermissions {
    const CLASS: ObjectClass = ObjectClass::Filesystem;
}
