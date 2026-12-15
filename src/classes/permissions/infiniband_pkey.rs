// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `infiniband_pkey` object class.
///
/// Covers InfiniBand partition keys, labeled with `ibpkeycon` by subnet prefix and pkey range.
/// Checked when a queue pair is set up to use a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum InfinibandPkeyPermissions {
    /// Use an InfiniBand partition key (pkey) on a subnet.
    Access,
}

impl Display for InfinibandPkeyPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InfinibandPkeyPermissions::Access => write!(f, "access"),
        }
    }
}

impl PermissionSet for InfinibandPkeyPermissions {
    const CLASS: ObjectClass = ObjectClass::InfinibandPkey;
}
