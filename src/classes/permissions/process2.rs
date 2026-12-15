// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `process2` object class.
///
/// Overflow of `process`, which ran out of room for permissions. Holds the domain transition
/// checks for processes running under `no_new_privs` or executing from a `nosuid` mount; the
/// source is the old domain and the target the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Process2Permissions {
    /// Transition to a new domain on `execve(2)` even though `no_new_privs` is set; the target is
    /// the new domain.
    NnpTransition,
    /// Transition to a new domain on `execve(2)` of a file on a `nosuid` mount; the target is
    /// the new domain.
    NoSuidTransition,
}

impl Display for Process2Permissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Process2Permissions::NnpTransition => write!(f, "nnp_transition"),
            Process2Permissions::NoSuidTransition => write!(f, "nosuid_transition"),
        }
    }
}

impl PermissionSet for Process2Permissions {
    const CLASS: ObjectClass = ObjectClass::Process2;
}
