// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_xfrm_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_XFRM`: managing IPsec SAs and policies
/// (`ip xfrm`, strongSwan, Libreswan, and CNIs that encrypt with IPsec).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkXfrmSocketPermissions {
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

impl Display for NetlinkXfrmSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkXfrmSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkXfrmSocketPermissions::Read => write!(f, "read"),
            NetlinkXfrmSocketPermissions::Write => write!(f, "write"),
            NetlinkXfrmSocketPermissions::Create => write!(f, "create"),
            NetlinkXfrmSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkXfrmSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkXfrmSocketPermissions::Lock => write!(f, "lock"),
            NetlinkXfrmSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkXfrmSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkXfrmSocketPermissions::Append => write!(f, "append"),
            NetlinkXfrmSocketPermissions::Map => write!(f, "map"),
            NetlinkXfrmSocketPermissions::Bind => write!(f, "bind"),
            NetlinkXfrmSocketPermissions::Connect => write!(f, "connect"),
            NetlinkXfrmSocketPermissions::Listen => write!(f, "listen"),
            NetlinkXfrmSocketPermissions::Accept => write!(f, "accept"),
            NetlinkXfrmSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkXfrmSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkXfrmSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkXfrmSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkXfrmSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkXfrmSocketPermissions::NameBind => write!(f, "name_bind"),
            NetlinkXfrmSocketPermissions::NlmsgRead => write!(f, "nlmsg_read"),
            NetlinkXfrmSocketPermissions::NlmsgWrite => write!(f, "nlmsg_write"),
            NetlinkXfrmSocketPermissions::Nlmsg => write!(f, "nlmsg"),
        }
    }
}

impl NetlinkXfrmSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkXfrmSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkXfrmSocket;
}
