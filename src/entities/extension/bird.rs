//! bird, from the `bird2` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// bird, from the `bird2` extension.
pub(super) struct Bird;

impl Entity for Bird {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
