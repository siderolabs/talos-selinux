// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `rawip_socket` object class.
///
/// Covers `AF_INET`/`AF_INET6` raw sockets (`SOCK_RAW`), and is the catch-all for inet sockets
/// that are not TCP, UDP, SCTP or ping, e.g. UDP-Lite. Without `extended_socket_class`, SCTP and
/// ping sockets land here as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum RawipSocketPermissions {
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
    /// Bind to an IP address; the target is the node's type.
    NodeBind,
}

impl Display for RawipSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RawipSocketPermissions::Ioctl => write!(f, "ioctl"),
            RawipSocketPermissions::Read => write!(f, "read"),
            RawipSocketPermissions::Write => write!(f, "write"),
            RawipSocketPermissions::Create => write!(f, "create"),
            RawipSocketPermissions::GetAttr => write!(f, "getattr"),
            RawipSocketPermissions::SetAttr => write!(f, "setattr"),
            RawipSocketPermissions::Lock => write!(f, "lock"),
            RawipSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            RawipSocketPermissions::RelabelTo => write!(f, "relabelto"),
            RawipSocketPermissions::Append => write!(f, "append"),
            RawipSocketPermissions::Map => write!(f, "map"),
            RawipSocketPermissions::Bind => write!(f, "bind"),
            RawipSocketPermissions::Connect => write!(f, "connect"),
            RawipSocketPermissions::Listen => write!(f, "listen"),
            RawipSocketPermissions::Accept => write!(f, "accept"),
            RawipSocketPermissions::GetOpt => write!(f, "getopt"),
            RawipSocketPermissions::SetOpt => write!(f, "setopt"),
            RawipSocketPermissions::Shutdown => write!(f, "shutdown"),
            RawipSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            RawipSocketPermissions::SendTo => write!(f, "sendto"),
            RawipSocketPermissions::NameBind => write!(f, "name_bind"),
            RawipSocketPermissions::NodeBind => write!(f, "node_bind"),
        }
    }
}

impl RawipSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for RawipSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::RawipSocket;
}
