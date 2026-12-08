//! The kubelet.

use crate::entities::{Entity, statement::EntityStatement};

/// The kubelet.
pub(super) struct Kubelet;

impl Entity for Kubelet {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
