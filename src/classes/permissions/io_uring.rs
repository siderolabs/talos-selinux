// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `io_uring` object class.
///
/// Covers io_uring instances, i.e. what a process may do through the ring: use it at all, spawn a
/// kernel polling thread, borrow another task's credentials, or pass commands straight to a
/// driver. The ring's fd itself is an `anon_inode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum IoUringPermissions {
    /// Run io_uring requests with another task's registered credentials (personality); the
    /// target is the domain of those credentials.
    OverrideCreds,
    /// Create an io_uring with a kernel submission-queue polling thread (`IORING_SETUP_SQPOLL`).
    SqPoll,
    /// Issue passthrough commands to a file (`IORING_OP_URING_CMD`); the target is the file's type.
    Cmd,
    /// Use io_uring at all (`io_uring_setup(2)`).
    Allowed,
}

impl Display for IoUringPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoUringPermissions::OverrideCreds => write!(f, "override_creds"),
            IoUringPermissions::SqPoll => write!(f, "sqpoll"),
            IoUringPermissions::Cmd => write!(f, "cmd"),
            IoUringPermissions::Allowed => write!(f, "allowed"),
        }
    }
}

impl PermissionSet for IoUringPermissions {
    const CLASS: ObjectClass = ObjectClass::IoUring;
}
