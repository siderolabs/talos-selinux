// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netlink_audit_socket` object class.
///
/// Covers `AF_NETLINK` sockets with protocol `NETLINK_AUDIT`: the audit subsystem's control
/// channel, used by `auditd` to receive records, by `auditctl` to manage rules, and by userspace
/// programs that submit their own audit messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetlinkAuditSocketPermissions {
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
    /// Send netlink messages that read kernel state.
    NlmsgRead,
    /// Send netlink messages that change kernel state.
    NlmsgWrite,
    /// Relay userspace messages into the audit log.
    NlmsgRelay,
    /// Read privileged audit state, such as the audit rules.
    NlmsgReadPriv,
    /// Configure TTY input auditing.
    NlmsgTtyAudit,
    /// Send netlink messages, checked per message type through extended permissions.
    Nlmsg,
}

impl Display for NetlinkAuditSocketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetlinkAuditSocketPermissions::Ioctl => write!(f, "ioctl"),
            NetlinkAuditSocketPermissions::Read => write!(f, "read"),
            NetlinkAuditSocketPermissions::Write => write!(f, "write"),
            NetlinkAuditSocketPermissions::Create => write!(f, "create"),
            NetlinkAuditSocketPermissions::GetAttr => write!(f, "getattr"),
            NetlinkAuditSocketPermissions::SetAttr => write!(f, "setattr"),
            NetlinkAuditSocketPermissions::Lock => write!(f, "lock"),
            NetlinkAuditSocketPermissions::RelabelFrom => write!(f, "relabelfrom"),
            NetlinkAuditSocketPermissions::RelabelTo => write!(f, "relabelto"),
            NetlinkAuditSocketPermissions::Append => write!(f, "append"),
            NetlinkAuditSocketPermissions::Map => write!(f, "map"),
            NetlinkAuditSocketPermissions::Bind => write!(f, "bind"),
            NetlinkAuditSocketPermissions::Connect => write!(f, "connect"),
            NetlinkAuditSocketPermissions::Listen => write!(f, "listen"),
            NetlinkAuditSocketPermissions::Accept => write!(f, "accept"),
            NetlinkAuditSocketPermissions::GetOpt => write!(f, "getopt"),
            NetlinkAuditSocketPermissions::SetOpt => write!(f, "setopt"),
            NetlinkAuditSocketPermissions::Shutdown => write!(f, "shutdown"),
            NetlinkAuditSocketPermissions::RecvFrom => write!(f, "recvfrom"),
            NetlinkAuditSocketPermissions::SendTo => write!(f, "sendto"),
            NetlinkAuditSocketPermissions::NameBind => write!(f, "name_bind"),
            NetlinkAuditSocketPermissions::NlmsgRead => write!(f, "nlmsg_read"),
            NetlinkAuditSocketPermissions::NlmsgWrite => write!(f, "nlmsg_write"),
            NetlinkAuditSocketPermissions::NlmsgRelay => write!(f, "nlmsg_relay"),
            NetlinkAuditSocketPermissions::NlmsgReadPriv => write!(f, "nlmsg_readpriv"),
            NetlinkAuditSocketPermissions::NlmsgTtyAudit => write!(f, "nlmsg_tty_audit"),
            NetlinkAuditSocketPermissions::Nlmsg => write!(f, "nlmsg"),
        }
    }
}

impl NetlinkAuditSocketPermissions {
    /// Every permission but `relabelfrom` and `relabelto`: full use of a
    /// socket, without changing its type.
    pub(crate) fn all_but_relabel() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::RelabelFrom, Self::RelabelTo].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for NetlinkAuditSocketPermissions {
    const CLASS: ObjectClass = ObjectClass::NetlinkAuditSocket;
}
