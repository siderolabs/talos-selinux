//! zerotier-one, from the `zerotier` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// zerotier-one, from the `zerotier` extension.
pub(super) struct Zerotier;

impl Entity for Zerotier {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
