//! Kubernetes pods.

use crate::entities::{Entity, statement::EntityStatement};

/// Kubernetes pods.
pub(super) struct Pods;

impl Entity for Pods {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
