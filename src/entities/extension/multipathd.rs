//! multipathd, from the `multipath-tools` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// multipathd, from the `multipath-tools` extension.
pub(super) struct Multipathd;

impl Entity for Multipathd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
