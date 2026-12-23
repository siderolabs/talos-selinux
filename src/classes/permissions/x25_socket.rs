// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `x25_socket` object class.
///
/// Covers `AF_X25` sockets: X.25 packet-switched networking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum X25SocketPermissions {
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

impl Display for X25SocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            X25SocketPermissions::Ioctl => write!(f, "ioctl"),
            X25SocketPermissions::Read => write!(f, "read"),
            X25SocketPermissions::Write => write!(f, "write"),
            X25SocketPermissions::Create => write!(f, "create"),
            X25SocketPermissions::GetAttr => write!(f, "getattr"),
            X25SocketPermissions::SetAttr => write!(f, "setattr"),
            X25SocketPermissions::Lock => write!(f, "lock"),
            X25SocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            X25SocketPermissions::RelabelTo => write!(f, "relabelto"),
            X25SocketPermissions::Append => write!(f, "append"),
            X25SocketPermissions::Map => write!(f, "map"),
            X25SocketPermissions::Bind => write!(f, "bind"),
            X25SocketPermissions::Connect => write!(f, "connect"),
            X25SocketPermissions::Listen => write!(f, "listen"),
            X25SocketPermissions::Accept => write!(f, "accept"),
            X25SocketPermissions::GetOpt => write!(f, "getopt"),
            X25SocketPermissions::SetOpt => write!(f, "setopt"),
            X25SocketPermissions::Shutdown => write!(f, "shutdown"),
            X25SocketPermissions::RecvFrom => write!(f, "recvfrom"),
            X25SocketPermissions::SendTo => write!(f, "sendto"),
            X25SocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl X25SocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for X25SocketPermissions {
    const CLASS: ObjectClass = ObjectClass::X25Socket;
}
