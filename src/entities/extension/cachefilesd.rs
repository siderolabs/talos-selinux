//! cachefilesd, from the `cachefilesd` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// cachefilesd, from the `cachefilesd` extension.
pub(super) struct Cachefilesd;

impl Entity for Cachefilesd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
