//! Kubernetes pods.

use crate::{
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// Kubernetes pods.
pub(super) struct Pods;

impl Entity for Pods {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![
            // Run the programs in the container's own files, without leaving
            // the pod's domain.
            EntityStatement::exec_self_transition(Domain::Pod, Domain::PodFile),
            EntityStatement::exec_self_transition(Domain::PodPrivileged, Domain::PodFile),
        ]
    }
}
