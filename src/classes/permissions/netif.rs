// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `netif` object class.
///
/// Covers network interfaces, labeled by name with `netifcon` (or the `netif` initial SID when no
/// rule matches). Checked as packets enter or leave an interface, with the packet's peer label as
/// the source; only active when peer labeling is in use or `always_check_network` is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum NetifPermissions {
    /// Receive packets on this network interface; the source is the packet's peer label
    /// (labeled networking only).
    Ingress,
    /// Send packets out of this network interface; the source is the packet's peer label
    /// (labeled networking only).
    Egress,
}

impl Display for NetifPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetifPermissions::Ingress => write!(f, "ingress"),
            NetifPermissions::Egress => write!(f, "egress"),
        }
    }
}

impl PermissionSet for NetifPermissions {
    const CLASS: ObjectClass = ObjectClass::Netif;
}
