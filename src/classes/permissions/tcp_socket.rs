// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `tcp_socket` object class.
///
/// Covers `AF_INET`/`AF_INET6` stream sockets using TCP or MPTCP (`SOCK_STREAM` or
/// `SOCK_SEQPACKET` with the default protocol, `IPPROTO_TCP` or `IPPROTO_MPTCP`). Ports are
/// checked by label (`portcon`): `name_bind` for binding, `name_connect` for outgoing
/// connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum TcpSocketPermissions {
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
    /// Connect to a port; the target is the port's type.
    NameConnect,
}

impl Display for TcpSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpSocketPermissions::Ioctl => write!(f, "ioctl"),
            TcpSocketPermissions::Read => write!(f, "read"),
            TcpSocketPermissions::Write => write!(f, "write"),
            TcpSocketPermissions::Create => write!(f, "create"),
            TcpSocketPermissions::GetAttr => write!(f, "getattr"),
            TcpSocketPermissions::SetAttr => write!(f, "setattr"),
            TcpSocketPermissions::Lock => write!(f, "lock"),
            TcpSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            TcpSocketPermissions::RelabelTo => write!(f, "relabelto"),
            TcpSocketPermissions::Append => write!(f, "append"),
            TcpSocketPermissions::Map => write!(f, "map"),
            TcpSocketPermissions::Bind => write!(f, "bind"),
            TcpSocketPermissions::Connect => write!(f, "connect"),
            TcpSocketPermissions::Listen => write!(f, "listen"),
            TcpSocketPermissions::Accept => write!(f, "accept"),
            TcpSocketPermissions::GetOpt => write!(f, "getopt"),
            TcpSocketPermissions::SetOpt => write!(f, "setopt"),
            TcpSocketPermissions::Shutdown => write!(f, "shutdown"),
            TcpSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            TcpSocketPermissions::SendTo => write!(f, "sendto"),
            TcpSocketPermissions::NameBind => write!(f, "name_bind"),
            TcpSocketPermissions::NodeBind => write!(f, "node_bind"),
            TcpSocketPermissions::NameConnect => write!(f, "name_connect"),
        }
    }
}

impl TcpSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for TcpSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::TcpSocket;
}
