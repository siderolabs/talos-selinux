//! The system containerd.

use crate::{
    classes::composites::CompositePermission,
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement as ES},
};

/// The system containerd.
pub(super) struct SystemContainerd;

impl Entity for SystemContainerd {
    fn statements(&self) -> Vec<ES> {
        // Signal the containers it runs.
        ES::allow_composite(
            Domain::SystemContainerd,
            CompositeDomain::SystemContainer,
            CompositePermission::Signal,
        )
    }
}
