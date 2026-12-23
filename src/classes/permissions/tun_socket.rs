// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `tun_socket` object class.
///
/// Covers the kernel socket behind a TUN/TAP interface, which is created or attached when a
/// process issues `TUNSETIFF` on `/dev/net/tun` (opening that device node is `chr_file`). The
/// socket takes the label of the process that created the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum TunSocketPermissions {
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
    /// Attach a queue to a multiqueue TUN/TAP device.
    AttachQueue,
}

impl Display for TunSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunSocketPermissions::Ioctl => write!(f, "ioctl"),
            TunSocketPermissions::Read => write!(f, "read"),
            TunSocketPermissions::Write => write!(f, "write"),
            TunSocketPermissions::Create => write!(f, "create"),
            TunSocketPermissions::GetAttr => write!(f, "getattr"),
            TunSocketPermissions::SetAttr => write!(f, "setattr"),
            TunSocketPermissions::Lock => write!(f, "lock"),
            TunSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            TunSocketPermissions::RelabelTo => write!(f, "relabelto"),
            TunSocketPermissions::Append => write!(f, "append"),
            TunSocketPermissions::Map => write!(f, "map"),
            TunSocketPermissions::Bind => write!(f, "bind"),
            TunSocketPermissions::Connect => write!(f, "connect"),
            TunSocketPermissions::Listen => write!(f, "listen"),
            TunSocketPermissions::Accept => write!(f, "accept"),
            TunSocketPermissions::GetOpt => write!(f, "getopt"),
            TunSocketPermissions::SetOpt => write!(f, "setopt"),
            TunSocketPermissions::Shutdown => write!(f, "shutdown"),
            TunSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            TunSocketPermissions::SendTo => write!(f, "sendto"),
            TunSocketPermissions::NameBind => write!(f, "name_bind"),
            TunSocketPermissions::AttachQueue => write!(f, "attach_queue"),
        }
    }
}

impl TunSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for TunSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::TunSocket;
}
