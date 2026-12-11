use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `memprotect` object class.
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
