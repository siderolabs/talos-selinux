//! Access to AWS Neuron devices (Inferentia and Trainium), for pods handed them
//! by the Neuron device plugin.

use crate::{
    classes::permissions::chr_file::ChrFilePermissions,
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// Access to the AWS Neuron device nodes.
pub(super) struct Neuron;

impl Entity for Neuron {
    fn statements(&self) -> Vec<EntityStatement> {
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
