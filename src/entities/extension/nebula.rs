//! nebula, from the `nebula` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// nebula, from the `nebula` extension.
pub(super) struct Nebula;

impl Entity for Nebula {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
