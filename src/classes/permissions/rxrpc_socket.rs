// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `rxrpc_socket` object class.
///
/// Covers `AF_RXRPC` sockets: RxRPC, the transport under the AFS distributed filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum RxrpcSocketPermissions {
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

impl Display for RxrpcSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RxrpcSocketPermissions::Ioctl => write!(f, "ioctl"),
            RxrpcSocketPermissions::Read => write!(f, "read"),
            RxrpcSocketPermissions::Write => write!(f, "write"),
            RxrpcSocketPermissions::Create => write!(f, "create"),
            RxrpcSocketPermissions::GetAttr => write!(f, "getattr"),
            RxrpcSocketPermissions::SetAttr => write!(f, "setattr"),
            RxrpcSocketPermissions::Lock => write!(f, "lock"),
            RxrpcSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            RxrpcSocketPermissions::RelabelTo => write!(f, "relabelto"),
            RxrpcSocketPermissions::Append => write!(f, "append"),
            RxrpcSocketPermissions::Map => write!(f, "map"),
            RxrpcSocketPermissions::Bind => write!(f, "bind"),
            RxrpcSocketPermissions::Connect => write!(f, "connect"),
            RxrpcSocketPermissions::Listen => write!(f, "listen"),
            RxrpcSocketPermissions::Accept => write!(f, "accept"),
            RxrpcSocketPermissions::GetOpt => write!(f, "getopt"),
            RxrpcSocketPermissions::SetOpt => write!(f, "setopt"),
            RxrpcSocketPermissions::Shutdown => write!(f, "shutdown"),
            RxrpcSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            RxrpcSocketPermissions::SendTo => write!(f, "sendto"),
            RxrpcSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl RxrpcSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for RxrpcSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::RxrpcSocket;
}
