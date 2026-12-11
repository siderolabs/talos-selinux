//! The system containerd.

use crate::{
    classes::composites::CompositePermission,
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement},
};

/// The system containerd.
pub(super) struct SystemContainerd;

impl Entity for SystemContainerd {
    fn statements(&self) -> Vec<EntityStatement> {
        // Signal the containers it runs.
        EntityStatement::allow_composite(
            Domain::SystemContainerd,
            CompositeDomain::SystemContainer,
            CompositePermission::Signal,
        )
    }
}
