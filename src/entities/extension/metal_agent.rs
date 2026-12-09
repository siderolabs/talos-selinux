//! talos-metal-agent, from the `metal-agent` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// talos-metal-agent, from the `metal-agent` extension.
pub(super) struct MetalAgent;

impl Entity for MetalAgent {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
