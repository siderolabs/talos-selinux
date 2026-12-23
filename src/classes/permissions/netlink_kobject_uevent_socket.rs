// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_kobject_uevent_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_KOBJECT_UEVENT`: kernel uevents (device
/// add/remove/change), consumed by udev and anything that listens for hotplug events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkKobjectUeventSocketPermissions {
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

impl Display for NetlinkKobjectUeventSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkKobjectUeventSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkKobjectUeventSocketPermissions::Read => write!(f, "read"),
            NetlinkKobjectUeventSocketPermissions::Write => write!(f, "write"),
            NetlinkKobjectUeventSocketPermissions::Create => write!(f, "create"),
            NetlinkKobjectUeventSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkKobjectUeventSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkKobjectUeventSocketPermissions::Lock => write!(f, "lock"),
            NetlinkKobjectUeventSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkKobjectUeventSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkKobjectUeventSocketPermissions::Append => write!(f, "append"),
            NetlinkKobjectUeventSocketPermissions::Map => write!(f, "map"),
            NetlinkKobjectUeventSocketPermissions::Bind => write!(f, "bind"),
            NetlinkKobjectUeventSocketPermissions::Connect => write!(f, "connect"),
            NetlinkKobjectUeventSocketPermissions::Listen => write!(f, "listen"),
            NetlinkKobjectUeventSocketPermissions::Accept => write!(f, "accept"),
            NetlinkKobjectUeventSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkKobjectUeventSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkKobjectUeventSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkKobjectUeventSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkKobjectUeventSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkKobjectUeventSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl NetlinkKobjectUeventSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkKobjectUeventSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkKobjectUeventSocket;
}
