//! nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.
pub(super) struct NvidiaFabricmanager;

impl Entity for NvidiaFabricmanager {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
