use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `user_namespace` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum UserNamespacePermissions {
    /// Create a user namespace (`unshare(2)` or `clone(2)` with `CLONE_NEWUSER`).
    Create,
}

impl Display for UserNamespacePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserNamespacePermissions::Create => write!(f, "create"),
        }
    }
}

impl PermissionSet for UserNamespacePermissions {
    const CLASS: ObjectClass = ObjectClass::UserNamespace;
}
