// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `alg_socket` object class.
///
/// Covers `AF_ALG` sockets: the userspace interface to the kernel crypto API (hashes, symmetric
/// ciphers, AEAD, RNGs), used by e.g. `cryptsetup` and `libkcapi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum AlgSocketPermissions {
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

impl Display for AlgSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlgSocketPermissions::Ioctl => write!(f, "ioctl"),
            AlgSocketPermissions::Read => write!(f, "read"),
            AlgSocketPermissions::Write => write!(f, "write"),
            AlgSocketPermissions::Create => write!(f, "create"),
            AlgSocketPermissions::GetAttr => write!(f, "getattr"),
            AlgSocketPermissions::SetAttr => write!(f, "setattr"),
            AlgSocketPermissions::Lock => write!(f, "lock"),
            AlgSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            AlgSocketPermissions::RelabelTo => write!(f, "relabelto"),
            AlgSocketPermissions::Append => write!(f, "append"),
            AlgSocketPermissions::Map => write!(f, "map"),
            AlgSocketPermissions::Bind => write!(f, "bind"),
            AlgSocketPermissions::Connect => write!(f, "connect"),
            AlgSocketPermissions::Listen => write!(f, "listen"),
            AlgSocketPermissions::Accept => write!(f, "accept"),
            AlgSocketPermissions::GetOpt => write!(f, "getopt"),
            AlgSocketPermissions::SetOpt => write!(f, "setopt"),
            AlgSocketPermissions::Shutdown => write!(f, "shutdown"),
            AlgSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            AlgSocketPermissions::SendTo => write!(f, "sendto"),
            AlgSocketPermissions::NameBind => write!(f, "name_bind"),
        }
    }
}

impl AlgSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for AlgSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::AlgSocket;
}
