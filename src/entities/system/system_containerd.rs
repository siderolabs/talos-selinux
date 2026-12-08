//! The system containerd.

use crate::entities::{Entity, statement::EntityStatement};

/// The system containerd.
pub(super) struct SystemContainerd;

impl Entity for SystemContainerd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
