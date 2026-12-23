// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `udp_socket` object class.
///
/// Covers `AF_INET`/`AF_INET6` datagram sockets using UDP (`SOCK_DGRAM` with the default protocol
/// or `IPPROTO_UDP`). UDP-Lite is `rawip_socket`, and ping sockets are `icmp_socket`. Binding a
/// port is checked by its label (`portcon`) via `name_bind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum UdpSocketPermissions {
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

impl Display for UdpSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UdpSocketPermissions::Ioctl => write!(f, "ioctl"),
            UdpSocketPermissions::Read => write!(f, "read"),
            UdpSocketPermissions::Write => write!(f, "write"),
            UdpSocketPermissions::Create => write!(f, "create"),
            UdpSocketPermissions::GetAttr => write!(f, "getattr"),
            UdpSocketPermissions::SetAttr => write!(f, "setattr"),
            UdpSocketPermissions::Lock => write!(f, "lock"),
            UdpSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            UdpSocketPermissions::RelabelTo => write!(f, "relabelto"),
            UdpSocketPermissions::Append => write!(f, "append"),
            UdpSocketPermissions::Map => write!(f, "map"),
            UdpSocketPermissions::Bind => write!(f, "bind"),
            UdpSocketPermissions::Connect => write!(f, "connect"),
            UdpSocketPermissions::Listen => write!(f, "listen"),
            UdpSocketPermissions::Accept => write!(f, "accept"),
            UdpSocketPermissions::GetOpt => write!(f, "getopt"),
            UdpSocketPermissions::SetOpt => write!(f, "setopt"),
            UdpSocketPermissions::Shutdown => write!(f, "shutdown"),
            UdpSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            UdpSocketPermissions::SendTo => write!(f, "sendto"),
            UdpSocketPermissions::NameBind => write!(f, "name_bind"),
            UdpSocketPermissions::NodeBind => write!(f, "node_bind"),
        }
    }
}

impl UdpSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for UdpSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::UdpSocket;
}
