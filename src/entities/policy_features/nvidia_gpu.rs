// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to NVIDIA GPUs, for pods handed them by the NVIDIA device plugin or
//! container toolkit.
//!
//! Everything here is in force only while the
//! [`PodNvidiaGpu`](Boolean::PodNvidiaGpu) boolean is on.

use crate::{
    booleans::PolicyBoolean,
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, devices::DeviceAccess},
    },
};

/// Access to the NVIDIA GPU device nodes.
pub(super) struct NvidiaGpu;

impl Entity for NvidiaGpu {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodNvidiaGpu,
                EntityPolicy {
                    devices: vec![
                        // CUDA maps GPU memory and the control nodes into the
                        // process.
                        DeviceAccess::allow(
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
                        ),
                    ],
                    ..Default::default()
                },
            )],
            ..Default::default()
        }
    }
}
