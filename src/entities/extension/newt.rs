//! newt, from the `newt` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// newt, from the `newt` extension.
pub(super) struct Newt;

impl Entity for Newt {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
