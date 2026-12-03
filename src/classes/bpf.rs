use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `bpf` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum BpfPermissions {
    MapCreate,
    MapRead,
    MapWrite,
    ProgLoad,
    ProgRun,
    MapCreateAs,
    ProgLoadAs,
}

impl Display for BpfPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BpfPermissions::MapCreate => write!(f, "map_create"),
            BpfPermissions::MapRead => write!(f, "map_read"),
            BpfPermissions::MapWrite => write!(f, "map_write"),
            BpfPermissions::ProgLoad => write!(f, "prog_load"),
            BpfPermissions::ProgRun => write!(f, "prog_run"),
            BpfPermissions::MapCreateAs => write!(f, "map_create_as"),
            BpfPermissions::ProgLoadAs => write!(f, "prog_load_as"),
        }
    }
}

impl PermissionSet for BpfPermissions {
    const CLASS: ObjectClass = ObjectClass::Bpf;
}
