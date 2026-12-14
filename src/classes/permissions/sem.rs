// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `sem` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SemPermissions {
    /// Create the object (`semget`, `msgget`, `shmget` with `IPC_CREAT`).
    Create,
    /// Remove the object (`IPC_RMID`).
    Destroy,
    /// Read the object's attributes (`IPC_STAT`).
    GetAttr,
    /// Change the object's attributes (`IPC_SET`).
    SetAttr,
    /// Read from the object.
    Read,
    /// Write to the object.
    Write,
    /// Look up an existing object by key (`semget`, `msgget`, `shmget`).
    Associate,
    /// Pass the Unix read permission check on the object.
    UnixRead,
    /// Pass the Unix write permission check on the object.
    UnixWrite,
}

impl Display for SemPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SemPermissions::Create => write!(f, "create"),
            SemPermissions::Destroy => write!(f, "destroy"),
            SemPermissions::GetAttr => write!(f, "getattr"),
            SemPermissions::SetAttr => write!(f, "setattr"),
            SemPermissions::Read => write!(f, "read"),
            SemPermissions::Write => write!(f, "write"),
            SemPermissions::Associate => write!(f, "associate"),
            SemPermissions::UnixRead => write!(f, "unix_read"),
            SemPermissions::UnixWrite => write!(f, "unix_write"),
        }
    }
}

impl PermissionSet for SemPermissions {
    const CLASS: ObjectClass = ObjectClass::Sem;
}
