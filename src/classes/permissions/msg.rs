// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `msg` object class.
///
/// Covers individual System V messages, as opposed to the queue (`msgq`) holding them. Each
/// message is labeled when it is sent, by default with the sender's domain, and the receiver is
/// checked against that label on `msgrcv(2)`. POSIX message queues are files (`file`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MsgPermissions {
    /// Enqueue a message on a System V message queue (`msgsnd(2)`).
    Send,
    /// Dequeue a message from a System V message queue (`msgrcv(2)`).
    Receive,
}

impl Display for MsgPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MsgPermissions::Send => write!(f, "send"),
            MsgPermissions::Receive => write!(f, "receive"),
        }
    }
}

impl PermissionSet for MsgPermissions {
    const CLASS: ObjectClass = ObjectClass::Msg;
}
