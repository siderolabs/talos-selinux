//! The pod (CRI) containerd.

use crate::{
    classes::composites::CompositePermission,
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement as ES},
};

/// The pod (CRI) containerd, which runs Kubernetes pods.
pub(super) struct PodCRIContainerd;

impl Entity for PodCRIContainerd {
    fn statements(&self) -> Vec<ES> {
        // Signal the pods it runs.
        ES::allow_composite(
            Domain::PodCRIContainerd,
            CompositeDomain::Pod,
            CompositePermission::Signal,
        )
    }
}
