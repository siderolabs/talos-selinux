//! talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.
pub(super) struct Vmtoolsd;

impl Entity for Vmtoolsd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
