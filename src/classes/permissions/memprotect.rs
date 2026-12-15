// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `memprotect` object class.
///
/// Covers memory-mapping checks that involve no file: mapping the low addresses guarded by
/// `vm.mmap_min_addr`. The target is the process's own domain (`self`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MemprotectPermissions {
    /// Map memory below `vm.mmap_min_addr`, e.g. page zero.
    MmapZero,
}

impl Display for MemprotectPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemprotectPermissions::MmapZero => write!(f, "mmap_zero"),
        }
    }
}

impl PermissionSet for MemprotectPermissions {
    const CLASS: ObjectClass = ObjectClass::Memprotect;
}
