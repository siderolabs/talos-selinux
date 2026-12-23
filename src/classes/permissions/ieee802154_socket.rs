// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `ieee802154_socket` object class.
///
/// Covers `AF_IEEE802154` sockets: IEEE 802.15.4 low-rate wireless networks, the link layer under
/// 6LoWPAN, Zigbee and Thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Ieee802154SocketPermissions {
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

impl Display for Ieee802154SocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ieee802154SocketPermissions::Ioctl => write!(f, "ioctl"),
            Ieee802154SocketPermissions::Read => write!(f, "read"),
            Ieee802154SocketPermissions::Write => write!(f, "write"),
            Ieee802154SocketPermissions::Create => write!(f, "create"),
            Ieee802154SocketPermissions::GetAttr => write!(f, "getattr"),
            Ieee802154SocketPermissions::SetAttr => write!(f, "setattr"),
            Ieee802154SocketPermissions::Lock => write!(f, "lock"),
            Ieee802154SocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            Ieee802154SocketPermissions::RelabelTo => write!(f, "relabelto"),
            Ieee802154SocketPermissions::Append => write!(f, "append"),
            Ieee802154SocketPermissions::Map => write!(f, "map"),
            Ieee802154SocketPermissions::Bind => write!(f, "bind"),
            Ieee802154SocketPermissions::Connect => write!(f, "connect"),
            Ieee802154SocketPermissions::Listen => write!(f, "listen"),
            Ieee802154SocketPermissions::Accept => write!(f, "accept"),
            Ieee802154SocketPermissions::GetOpt => write!(f, "getopt"),
            Ieee802154SocketPermissions::SetOpt => write!(f, "setopt"),
            Ieee802154SocketPermissions::Shutdown => write!(f, "shutdown"),
            Ieee802154SocketPermissions::RecvFrom => write!(f, "recvfrom"),
            Ieee802154SocketPermissions::SendTo => write!(f, "sendto"),
            Ieee802154SocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl Ieee802154SocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for Ieee802154SocketPermissions {
    const CLASS: ObjectClass = ObjectClass::Ieee802154Socket;
}
