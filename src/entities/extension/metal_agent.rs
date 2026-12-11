//! talos-metal-agent, from the `metal-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// talos-metal-agent, from the `metal-agent` extension.
pub(super) struct MetalAgent;

impl Entity for MetalAgent {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
