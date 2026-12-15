// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `ipc` object class.
///
/// A generic System V IPC class that current kernels do not check: every SysV IPC object gets the
/// more specific `sem`, `msgq` or `shm` class instead. It remains in the class map so existing
/// policies keep loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum IpcPermissions {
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

impl Display for IpcPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcPermissions::Create => write!(f, "create"),
            IpcPermissions::Destroy => write!(f, "destroy"),
            IpcPermissions::GetAttr => write!(f, "getattr"),
            IpcPermissions::SetAttr => write!(f, "setattr"),
            IpcPermissions::Read => write!(f, "read"),
            IpcPermissions::Write => write!(f, "write"),
            IpcPermissions::Associate => write!(f, "associate"),
            IpcPermissions::UnixRead => write!(f, "unix_read"),
            IpcPermissions::UnixWrite => write!(f, "unix_write"),
        }
    }
}

impl PermissionSet for IpcPermissions {
    const CLASS: ObjectClass = ObjectClass::Ipc;
}
