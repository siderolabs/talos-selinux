// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `msgq` object class.
///
/// Covers System V message queues (`msgget(2)`, `msgsnd(2)`, `msgrcv(2)`, `msgctl(2)`); the
/// messages inside are checked separately as `msg`. Not POSIX message queues (`mq_open(3)`), which
/// are files on the mqueue filesystem and fall under `file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MsgqPermissions {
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
    /// Put a message on the queue (`msgsnd(2)`).
    Enqueue,
}

impl Display for MsgqPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MsgqPermissions::Create => write!(f, "create"),
            MsgqPermissions::Destroy => write!(f, "destroy"),
            MsgqPermissions::GetAttr => write!(f, "getattr"),
            MsgqPermissions::SetAttr => write!(f, "setattr"),
            MsgqPermissions::Read => write!(f, "read"),
            MsgqPermissions::Write => write!(f, "write"),
            MsgqPermissions::Associate => write!(f, "associate"),
            MsgqPermissions::UnixRead => write!(f, "unix_read"),
            MsgqPermissions::UnixWrite => write!(f, "unix_write"),
            MsgqPermissions::Enqueue => write!(f, "enqueue"),
        }
    }
}

impl PermissionSet for MsgqPermissions {
    const CLASS: ObjectClass = ObjectClass::Msgq;
}
