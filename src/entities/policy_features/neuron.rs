// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to AWS Neuron devices (Inferentia and Trainium), for pods handed them
//! by the Neuron device plugin.
//!
//! Everything here is in force only while the [`PodNeuron`](Boolean::PodNeuron)
//! boolean is on.

use crate::{
    booleans::PolicyBoolean,
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, devices::DeviceAccess},
    },
};

/// Access to the AWS Neuron device nodes.
pub(super) struct Neuron;

impl Entity for Neuron {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodNeuron,
                EntityPolicy {
                    devices: vec![
                        // The Neuron runtime maps device memory into the
                        // process.
                        DeviceAccess::allow(
                            CD::Pod,
                            D::NeuronDevice,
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
