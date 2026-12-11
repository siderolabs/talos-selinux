//! nvidia-persistenced, from the `nvidia-container-toolkit` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// nvidia-persistenced, from the `nvidia-container-toolkit` extension.
pub(super) struct NvidiaPersistenced;

impl Entity for NvidiaPersistenced {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
