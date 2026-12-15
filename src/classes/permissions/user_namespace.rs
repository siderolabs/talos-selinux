// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `user_namespace` object class.
///
/// Covers user namespaces. Only creating one is checked, with the creating process's own domain
/// (`self`) as the target; what a process may then do inside it falls under `cap_userns` and
/// `cap2_userns`.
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
