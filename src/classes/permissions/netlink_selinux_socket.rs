// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_selinux_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_SELINUX`: notifications of policy reloads
/// and enforcing-mode changes, used by libselinux's userspace AVC to flush its cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkSelinuxSocketPermissions {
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

impl Display for NetlinkSelinuxSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkSelinuxSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkSelinuxSocketPermissions::Read => write!(f, "read"),
            NetlinkSelinuxSocketPermissions::Write => write!(f, "write"),
            NetlinkSelinuxSocketPermissions::Create => write!(f, "create"),
            NetlinkSelinuxSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkSelinuxSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkSelinuxSocketPermissions::Lock => write!(f, "lock"),
            NetlinkSelinuxSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkSelinuxSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkSelinuxSocketPermissions::Append => write!(f, "append"),
            NetlinkSelinuxSocketPermissions::Map => write!(f, "map"),
            NetlinkSelinuxSocketPermissions::Bind => write!(f, "bind"),
            NetlinkSelinuxSocketPermissions::Connect => write!(f, "connect"),
            NetlinkSelinuxSocketPermissions::Listen => write!(f, "listen"),
            NetlinkSelinuxSocketPermissions::Accept => write!(f, "accept"),
            NetlinkSelinuxSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkSelinuxSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkSelinuxSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkSelinuxSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkSelinuxSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkSelinuxSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl NetlinkSelinuxSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkSelinuxSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkSelinuxSocket;
}
