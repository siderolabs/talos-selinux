//! The kubelet.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// The kubelet.
pub(super) struct Kubelet;

impl Entity for Kubelet {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
