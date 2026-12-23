// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `icmp_socket` object class.
///
/// Covers ICMP "ping" sockets: `SOCK_DGRAM` sockets with `IPPROTO_ICMP` or `IPPROTO_ICMPV6`, which
/// let unprivileged processes send echo requests (gated by `net.ipv4.ping_group_range`). Raw ICMP
/// (`SOCK_RAW`) is `rawip_socket`, and so are ping sockets when the policy does not enable
/// `extended_socket_class`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum IcmpSocketPermissions {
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

impl Display for IcmpSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IcmpSocketPermissions::Ioctl => write!(f, "ioctl"),
            IcmpSocketPermissions::Read => write!(f, "read"),
            IcmpSocketPermissions::Write => write!(f, "write"),
            IcmpSocketPermissions::Create => write!(f, "create"),
            IcmpSocketPermissions::GetAttr => write!(f, "getattr"),
            IcmpSocketPermissions::SetAttr => write!(f, "setattr"),
            IcmpSocketPermissions::Lock => write!(f, "lock"),
            IcmpSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            IcmpSocketPermissions::RelabelTo => write!(f, "relabelto"),
            IcmpSocketPermissions::Append => write!(f, "append"),
            IcmpSocketPermissions::Map => write!(f, "map"),
            IcmpSocketPermissions::Bind => write!(f, "bind"),
            IcmpSocketPermissions::Connect => write!(f, "connect"),
            IcmpSocketPermissions::Listen => write!(f, "listen"),
            IcmpSocketPermissions::Accept => write!(f, "accept"),
            IcmpSocketPermissions::GetOpt => write!(f, "getopt"),
            IcmpSocketPermissions::SetOpt => write!(f, "setopt"),
            IcmpSocketPermissions::Shutdown => write!(f, "shutdown"),
            IcmpSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            IcmpSocketPermissions::SendTo => write!(f, "sendto"),
            IcmpSocketPermissions::NameBind => write!(f, "name_bind"),
            IcmpSocketPermissions::NodeBind => write!(f, "node_bind"),
        }
    }
}

impl IcmpSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for IcmpSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::IcmpSocket;
}
