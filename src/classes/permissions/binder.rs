use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `binder` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum BinderPermissions {
    /// Make a binder transaction on behalf of another process; the target is the impersonated process.
    Impersonate,
    /// Send a binder transaction (call) to the target process.
    Call,
    /// Become the binder context manager, e.g. `servicemanager` (`BINDER_SET_CONTEXT_MGR`).
    SetContextMgr,
    /// Pass a binder reference to the target process.
    Transfer,
}

impl Display for BinderPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BinderPermissions::Impersonate => write!(f, "impersonate"),
            BinderPermissions::Call => write!(f, "call"),
            BinderPermissions::SetContextMgr => write!(f, "set_context_mgr"),
            BinderPermissions::Transfer => write!(f, "transfer"),
        }
    }
}

impl PermissionSet for BinderPermissions {
    const CLASS: ObjectClass = ObjectClass::Binder;
}
