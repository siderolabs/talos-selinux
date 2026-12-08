//! The CRI containerd, etcd and the Kubernetes control plane files.

use crate::entities::{Entity, statement::EntityStatement};

/// The CRI containerd, etcd and the Kubernetes control plane files.
pub(super) struct Cri;

impl Entity for Cri {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
