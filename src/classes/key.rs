use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `key` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum KeyPermissions {
    View,
    Read,
    Write,
    Search,
    Link,
    SetAttr,
    Create,
}

impl Display for KeyPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyPermissions::View => write!(f, "view"),
            KeyPermissions::Read => write!(f, "read"),
            KeyPermissions::Write => write!(f, "write"),
            KeyPermissions::Search => write!(f, "search"),
            KeyPermissions::Link => write!(f, "link"),
            KeyPermissions::SetAttr => write!(f, "setattr"),
            KeyPermissions::Create => write!(f, "create"),
        }
    }
}

impl PermissionSet for KeyPermissions {
    const CLASS: ObjectClass = ObjectClass::Key;
}
