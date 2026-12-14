// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to AWS Neuron devices (Inferentia and Trainium), for pods handed them
//! by the Neuron device plugin.

use crate::{
    classes::permissions::chr_file::ChrFilePermissions,
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the AWS Neuron device nodes.
pub(super) struct Neuron;

impl Entity for Neuron {
    fn statements(&self) -> Vec<ES> {
        // The Neuron runtime maps device memory into the process.
        super::device_access(
            Domain::NeuronDevice,
            [
                ChrFilePermissions::GetAttr,
                ChrFilePermissions::Open,
                ChrFilePermissions::Read,
                ChrFilePermissions::Write,
                ChrFilePermissions::Ioctl,
                ChrFilePermissions::Map,
            ],
        )
    }
}
