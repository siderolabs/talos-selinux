// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `bpf` object class.
///
/// Covers eBPF maps, programs and tokens as handled through `bpf(2)`. Maps and programs carry
/// the label of the process that created them, and are checked again whenever another process
/// gets hold of their fd (by `BPF_*_GET_FD_BY_ID`, a pinned path, or fd passing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum BpfPermissions {
    /// Create a BPF map (`bpf(2)` with `BPF_MAP_CREATE`).
    MapCreate,
    /// Read from a BPF map, including obtaining a readable fd for it.
    MapRead,
    /// Write to a BPF map, including obtaining a writable fd for it.
    MapWrite,
    /// Load a BPF program (`bpf(2)` with `BPF_PROG_LOAD`).
    ProgLoad,
    /// Run or attach a BPF program, including obtaining an fd for it.
    ProgRun,
    /// Create a BPF map through a delegated BPF token.
    MapCreateAs,
    /// Load a BPF program through a delegated BPF token.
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
