// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `rds_socket` object class.
///
/// Covers `AF_RDS` sockets: Reliable Datagram Sockets, over InfiniBand/RDMA or TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum RdsSocketPermissions {
    /// Issue `ioctl(2)` requests.
    Ioctl,
    /// Receive data (`read(2)`, `recvmsg(2)`).
    Read,
    /// Send data (`write(2)`, `sendmsg(2)`).
    Write,
    /// Create a socket (`socket(2)`).
    Create,
    /// Read the socket's attributes, e.g. `getsockname(2)`, `getpeername(2)`.
    GetAttr,
    /// Change attributes: mode, ownership, timestamps (`chmod`, `chown`, `utimes`).
    SetAttr,
    /// Take a lock (`flock(2)`, `fcntl(2)` locks).
    Lock,
    /// Change the label of an object away from this type.
    RelabelFrom,
    /// Change the label of an object to this type.
    RelabelTo,
    /// Write in append-only mode (`O_APPEND`).
    Append,
    /// Memory-map the object (`mmap(2)`).
    Map,
    /// Bind the socket to an address (`bind(2)`).
    Bind,
    /// Connect the socket (`connect(2)`).
    Connect,
    /// Listen for connections (`listen(2)`).
    Listen,
    /// Accept a connection (`accept(2)`).
    Accept,
    /// Read socket options (`getsockopt(2)`).
    GetOpt,
    /// Set socket options (`setsockopt(2)`).
    SetOpt,
    /// Shut down part of a full-duplex connection (`shutdown(2)`).
    Shutdown,
    /// Receive packets from a peer labeled through NetLabel; the target is the peer's type.
    RecvFrom,
    /// Send a datagram to a Unix datagram socket; the target is the receiving socket's type.
    SendTo,
    /// Bind to a port; the target is the port's type.
    NameBind,
}

impl Display for RdsSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RdsSocketPermissions::Ioctl => write!(f, "ioctl"),
            RdsSocketPermissions::Read => write!(f, "read"),
            RdsSocketPermissions::Write => write!(f, "write"),
            RdsSocketPermissions::Create => write!(f, "create"),
            RdsSocketPermissions::GetAttr => write!(f, "getattr"),
            RdsSocketPermissions::SetAttr => write!(f, "setattr"),
            RdsSocketPermissions::Lock => write!(f, "lock"),
            RdsSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            RdsSocketPermissions::RelabelTo => write!(f, "relabelto"),
            RdsSocketPermissions::Append => write!(f, "append"),
            RdsSocketPermissions::Map => write!(f, "map"),
            RdsSocketPermissions::Bind => write!(f, "bind"),
            RdsSocketPermissions::Connect => write!(f, "connect"),
            RdsSocketPermissions::Listen => write!(f, "listen"),
            RdsSocketPermissions::Accept => write!(f, "accept"),
            RdsSocketPermissions::GetOpt => write!(f, "getopt"),
            RdsSocketPermissions::SetOpt => write!(f, "setopt"),
            RdsSocketPermissions::Shutdown => write!(f, "shutdown"),
            RdsSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            RdsSocketPermissions::SendTo => write!(f, "sendto"),
            RdsSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl RdsSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for RdsSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::RdsSocket;
}
