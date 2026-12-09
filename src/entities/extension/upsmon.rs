//! upsmon, from the `nut-client` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// upsmon, from the `nut-client` extension.
pub(super) struct Upsmon;

impl Entity for Upsmon {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
