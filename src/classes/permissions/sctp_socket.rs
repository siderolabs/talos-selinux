// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `sctp_socket` object class.
///
/// Covers `AF_INET`/`AF_INET6` SCTP sockets (`SOCK_STREAM` or `SOCK_SEQPACKET` with
/// `IPPROTO_SCTP`). Without `extended_socket_class` they are checked as `rawip_socket` instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SctpSocketPermissions {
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
    /// Connect to a port; the target is the port's type.
    NameConnect,
    /// Set up an SCTP association with a peer.
    Association,
}

impl Display for SctpSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SctpSocketPermissions::Ioctl => write!(f, "ioctl"),
            SctpSocketPermissions::Read => write!(f, "read"),
            SctpSocketPermissions::Write => write!(f, "write"),
            SctpSocketPermissions::Create => write!(f, "create"),
            SctpSocketPermissions::GetAttr => write!(f, "getattr"),
            SctpSocketPermissions::SetAttr => write!(f, "setattr"),
            SctpSocketPermissions::Lock => write!(f, "lock"),
            SctpSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            SctpSocketPermissions::RelabelTo => write!(f, "relabelto"),
            SctpSocketPermissions::Append => write!(f, "append"),
            SctpSocketPermissions::Map => write!(f, "map"),
            SctpSocketPermissions::Bind => write!(f, "bind"),
            SctpSocketPermissions::Connect => write!(f, "connect"),
            SctpSocketPermissions::Listen => write!(f, "listen"),
            SctpSocketPermissions::Accept => write!(f, "accept"),
            SctpSocketPermissions::GetOpt => write!(f, "getopt"),
            SctpSocketPermissions::SetOpt => write!(f, "setopt"),
            SctpSocketPermissions::Shutdown => write!(f, "shutdown"),
            SctpSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            SctpSocketPermissions::SendTo => write!(f, "sendto"),
            SctpSocketPermissions::NameBind => write!(f, "name_bind"),
            SctpSocketPermissions::NodeBind => write!(f, "node_bind"),
            SctpSocketPermissions::NameConnect => write!(f, "name_connect"),
            SctpSocketPermissions::Association => write!(f, "association"),
        }
    }
}

impl SctpSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for SctpSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::SctpSocket;
}
