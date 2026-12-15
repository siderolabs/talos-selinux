// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `binder` object class.
///
/// Covers Android Binder IPC. There is no separate binder object: both source and target are
/// process domains, and the checks gate becoming the context manager, making transactions, and
/// passing binder references and file descriptors between processes. Only relevant on kernels
/// with the binder driver (binderfs) enabled.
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
