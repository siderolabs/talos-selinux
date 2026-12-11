//! cachefilesd, from the `cachefilesd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// cachefilesd, from the `cachefilesd` extension.
pub(super) struct Cachefilesd;

impl Entity for Cachefilesd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
