//! netbird, from the `netbird` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// netbird, from the `netbird` extension.
pub(super) struct Netbird;

impl Entity for Netbird {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
