//! The pod (CRI) containerd.

use crate::entities::{Entity, statement::EntityStatement};

/// The pod (CRI) containerd, which runs Kubernetes pods.
pub(super) struct PodCRIContainerd;

impl Entity for PodCRIContainerd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
