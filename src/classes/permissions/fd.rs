// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `fd` object class.
///
/// Covers open file descriptions as objects in their own right, apart from the file they refer
/// to. The target is the domain that opened the fd, so this is checked whenever a process uses an
/// fd opened by a different domain (inherited across `execve(2)`, received over `SCM_RIGHTS` or
/// binder), in addition to the checks on the underlying file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum FdPermissions {
    /// Use a file descriptor opened by another domain, e.g. inherited across `execve(2)` or
    /// received via `SCM_RIGHTS`; the target is the domain that opened it.
    Use,
}

impl Display for FdPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FdPermissions::Use => write!(f, "use"),
        }
    }
}

impl PermissionSet for FdPermissions {
    const CLASS: ObjectClass = ObjectClass::Fd;
}
