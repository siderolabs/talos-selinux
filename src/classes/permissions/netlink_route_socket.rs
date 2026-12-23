// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_route_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_ROUTE`: rtnetlink, the interface for reading
/// and changing links, addresses, routes, neighbors, rules and qdiscs (`ip(8)`, network managers,
/// CNI plugins). The kernel sorts each message type into a read or a write permission, so
/// listing and modifying can be allowed separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkRouteSocketPermissions {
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
    /// Send netlink messages that read kernel state.
    NlmsgRead,
    /// Send netlink messages that change kernel state.
    NlmsgWrite,
    /// Send netlink messages, checked per message type through extended permissions.
    Nlmsg,
}

impl Display for NetlinkRouteSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkRouteSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkRouteSocketPermissions::Read => write!(f, "read"),
            NetlinkRouteSocketPermissions::Write => write!(f, "write"),
            NetlinkRouteSocketPermissions::Create => write!(f, "create"),
            NetlinkRouteSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkRouteSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkRouteSocketPermissions::Lock => write!(f, "lock"),
            NetlinkRouteSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkRouteSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkRouteSocketPermissions::Append => write!(f, "append"),
            NetlinkRouteSocketPermissions::Map => write!(f, "map"),
            NetlinkRouteSocketPermissions::Bind => write!(f, "bind"),
            NetlinkRouteSocketPermissions::Connect => write!(f, "connect"),
            NetlinkRouteSocketPermissions::Listen => write!(f, "listen"),
            NetlinkRouteSocketPermissions::Accept => write!(f, "accept"),
            NetlinkRouteSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkRouteSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkRouteSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkRouteSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkRouteSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkRouteSocketPermissions::NameBind => write!(f, "name_bind"),
            NetlinkRouteSocketPermissions::NlmsgRead => write!(f, "nlmsg_read"),
            NetlinkRouteSocketPermissions::NlmsgWrite => write!(f, "nlmsg_write"),
            NetlinkRouteSocketPermissions::Nlmsg => write!(f, "nlmsg"),
        }
    }
}

impl NetlinkRouteSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkRouteSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkRouteSocket;
}
