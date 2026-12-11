//! Access to NVIDIA GPUs, for pods handed them by the NVIDIA device plugin or
//! container toolkit.

use crate::{
    classes::permissions::chr_file::ChrFilePermissions,
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the NVIDIA GPU device nodes.
pub(super) struct NvidiaGpu;

impl Entity for NvidiaGpu {
    fn statements(&self) -> Vec<ES> {
        // CUDA maps GPU memory and the control nodes into the process.
        super::device_access(
            Domain::NvidiaDevice,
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
