//! The pod (CRI) containerd.

use crate::{
    classes::composites::CompositePermission,
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement},
};

/// The pod (CRI) containerd, which runs Kubernetes pods.
pub(super) struct PodCRIContainerd;

impl Entity for PodCRIContainerd {
    fn statements(&self) -> Vec<EntityStatement> {
        // Signal the pods it runs.
        EntityStatement::allow_composite(
            Domain::PodCRIContainerd,
            CompositeDomain::Pod,
            CompositePermission::Signal,
        )
    }
}
