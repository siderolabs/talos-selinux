// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `infiniband_endport` object class.
///
/// Covers InfiniBand end ports, labeled with `ibendportcon` by device name and port number.
/// Checked when a process wants to manage the subnet through a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum InfinibandEndportPermissions {
    /// Send subnet management packets on an InfiniBand end port (access to the SMI queue pair).
    ManageSubnet,
}

impl Display for InfinibandEndportPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InfinibandEndportPermissions::ManageSubnet => write!(f, "manage_subnet"),
        }
    }
}

impl PermissionSet for InfinibandEndportPermissions {
    const CLASS: ObjectClass = ObjectClass::InfinibandEndport;
}
