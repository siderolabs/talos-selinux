//! upsmon, from the `nut-client` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// upsmon, from the `nut-client` extension.
pub(super) struct Upsmon;

impl Entity for Upsmon {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
