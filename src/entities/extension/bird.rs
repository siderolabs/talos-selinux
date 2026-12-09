//! bird, from the `bird2` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// bird, from the `bird2` extension.
pub(super) struct Bird;

impl Entity for Bird {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
