// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to NVIDIA GPUs, for pods handed them by the NVIDIA device plugin or
//! container toolkit.

use crate::{
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the NVIDIA GPU device nodes.
pub(super) struct NvidiaGpu;

impl Entity for NvidiaGpu {
    fn statements(&self) -> Vec<ES> {
        // CUDA maps GPU memory and the control nodes into the process.
        vec![ES::allow(
            CD::Pod,
            D::NvidiaDevice,
            [
                ChrFilePermissions::GetAttr,
                ChrFilePermissions::Open,
                ChrFilePermissions::Read,
                ChrFilePermissions::Write,
                ChrFilePermissions::Ioctl,
                ChrFilePermissions::Map,
            ],
        )]
    }
}
