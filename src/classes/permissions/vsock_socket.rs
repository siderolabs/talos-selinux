// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `vsock_socket` object class.
///
/// Covers `AF_VSOCK` sockets: communication between a VM and its host (virtio-vsock, Hyper-V
/// sockets, VMware VMCI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum VsockSocketPermissions {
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

impl Display for VsockSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VsockSocketPermissions::Ioctl => write!(f, "ioctl"),
            VsockSocketPermissions::Read => write!(f, "read"),
            VsockSocketPermissions::Write => write!(f, "write"),
            VsockSocketPermissions::Create => write!(f, "create"),
            VsockSocketPermissions::GetAttr => write!(f, "getattr"),
            VsockSocketPermissions::SetAttr => write!(f, "setattr"),
            VsockSocketPermissions::Lock => write!(f, "lock"),
            VsockSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            VsockSocketPermissions::RelabelTo => write!(f, "relabelto"),
            VsockSocketPermissions::Append => write!(f, "append"),
            VsockSocketPermissions::Map => write!(f, "map"),
            VsockSocketPermissions::Bind => write!(f, "bind"),
            VsockSocketPermissions::Connect => write!(f, "connect"),
            VsockSocketPermissions::Listen => write!(f, "listen"),
            VsockSocketPermissions::Accept => write!(f, "accept"),
            VsockSocketPermissions::GetOpt => write!(f, "getopt"),
            VsockSocketPermissions::SetOpt => write!(f, "setopt"),
            VsockSocketPermissions::Shutdown => write!(f, "shutdown"),
            VsockSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            VsockSocketPermissions::SendTo => write!(f, "sendto"),
            VsockSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl VsockSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for VsockSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::VsockSocket;
}
