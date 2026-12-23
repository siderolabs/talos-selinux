// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_fib_lookup_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_FIB_LOOKUP`: direct lookups in the IPv4
/// forwarding table, rarely used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkFibLookupSocketPermissions {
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

impl Display for NetlinkFibLookupSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkFibLookupSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkFibLookupSocketPermissions::Read => write!(f, "read"),
            NetlinkFibLookupSocketPermissions::Write => write!(f, "write"),
            NetlinkFibLookupSocketPermissions::Create => write!(f, "create"),
            NetlinkFibLookupSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkFibLookupSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkFibLookupSocketPermissions::Lock => write!(f, "lock"),
            NetlinkFibLookupSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkFibLookupSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkFibLookupSocketPermissions::Append => write!(f, "append"),
            NetlinkFibLookupSocketPermissions::Map => write!(f, "map"),
            NetlinkFibLookupSocketPermissions::Bind => write!(f, "bind"),
            NetlinkFibLookupSocketPermissions::Connect => write!(f, "connect"),
            NetlinkFibLookupSocketPermissions::Listen => write!(f, "listen"),
            NetlinkFibLookupSocketPermissions::Accept => write!(f, "accept"),
            NetlinkFibLookupSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkFibLookupSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkFibLookupSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkFibLookupSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkFibLookupSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkFibLookupSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl NetlinkFibLookupSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkFibLookupSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkFibLookupSocket;
}
