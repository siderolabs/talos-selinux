// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `unix_stream_socket` object class.
///
/// Covers `AF_UNIX` stream and seqpacket sockets (`SOCK_STREAM`, `SOCK_SEQPACKET`), which carry
/// most local IPC: container runtime and CRI sockets, D-Bus, and so on. Connecting to a pathname
/// socket takes `write` on its `sock_file` plus `connectto` on the listening socket's domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum UnixStreamSocketPermissions {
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
    /// Connect to a Unix stream socket; the target is the listening process's domain.
    ConnectTo,
}

impl Display for UnixStreamSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnixStreamSocketPermissions::Ioctl => write!(f, "ioctl"),
            UnixStreamSocketPermissions::Read => write!(f, "read"),
            UnixStreamSocketPermissions::Write => write!(f, "write"),
            UnixStreamSocketPermissions::Create => write!(f, "create"),
            UnixStreamSocketPermissions::GetAttr => write!(f, "getattr"),
            UnixStreamSocketPermissions::SetAttr => write!(f, "setattr"),
            UnixStreamSocketPermissions::Lock => write!(f, "lock"),
            UnixStreamSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            UnixStreamSocketPermissions::RelabelTo => write!(f, "relabelto"),
            UnixStreamSocketPermissions::Append => write!(f, "append"),
            UnixStreamSocketPermissions::Map => write!(f, "map"),
            UnixStreamSocketPermissions::Bind => write!(f, "bind"),
            UnixStreamSocketPermissions::Connect => write!(f, "connect"),
            UnixStreamSocketPermissions::Listen => write!(f, "listen"),
            UnixStreamSocketPermissions::Accept => write!(f, "accept"),
            UnixStreamSocketPermissions::GetOpt => write!(f, "getopt"),
            UnixStreamSocketPermissions::SetOpt => write!(f, "setopt"),
            UnixStreamSocketPermissions::Shutdown => write!(f, "shutdown"),
            UnixStreamSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            UnixStreamSocketPermissions::SendTo => write!(f, "sendto"),
            UnixStreamSocketPermissions::NameBind => write!(f, "name_bind"),
            UnixStreamSocketPermissions::ConnectTo => write!(f, "connectto"),
        }
    }
}

impl UnixStreamSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for UnixStreamSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::UnixStreamSocket;
}
