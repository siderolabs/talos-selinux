// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `node` object class.
///
/// Covers network nodes, i.e. IP addresses and subnets labeled with `nodecon` (or the `node`
/// initial SID when no rule matches). Checked as packets arrive from or are sent to an address,
/// with the packet's peer label as the source; only active when peer labeling is in use or
/// `always_check_network` is enabled. Binding a socket to a local address is the socket's
/// `node_bind`, not this class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NodePermissions {
    /// Receive packets from this node (network address); the source is the packet's peer
    /// label (labeled networking only).
    RecvFrom,
    /// Send packets to this node (network address); the source is the packet's peer label
    /// (labeled networking only).
    SendTo,
}

impl Display for NodePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodePermissions::RecvFrom => write!(f, "recvfrom"),
            NodePermissions::SendTo => write!(f, "sendto"),
        }
    }
}

impl PermissionSet for NodePermissions {
    const CLASS: ObjectClass = ObjectClass::Node;
}
