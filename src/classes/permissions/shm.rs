// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `shm` object class.
///
/// Covers System V shared memory segments (`shmget(2)`, `shmat(2)`, `shmdt(2)`, `shmctl(2)`).
/// Other shared memory is not checked here: POSIX shared memory (`shm_open(3)`) is a regular file
/// on the tmpfs at `/dev/shm` (`file`), `memfd_create(2)` gives a `memfd_file` (or `file`), and
/// `MAP_SHARED | MAP_ANONYMOUS` mappings have no object to check at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ShmPermissions {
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
    /// Lock the segment in memory (`SHM_LOCK`).
    Lock,
}

impl Display for ShmPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShmPermissions::Create => write!(f, "create"),
            ShmPermissions::Destroy => write!(f, "destroy"),
            ShmPermissions::GetAttr => write!(f, "getattr"),
            ShmPermissions::SetAttr => write!(f, "setattr"),
            ShmPermissions::Read => write!(f, "read"),
            ShmPermissions::Write => write!(f, "write"),
            ShmPermissions::Associate => write!(f, "associate"),
            ShmPermissions::UnixRead => write!(f, "unix_read"),
            ShmPermissions::UnixWrite => write!(f, "unix_write"),
            ShmPermissions::Lock => write!(f, "lock"),
        }
    }
}

impl PermissionSet for ShmPermissions {
    const CLASS: ObjectClass = ObjectClass::Shm;
}
