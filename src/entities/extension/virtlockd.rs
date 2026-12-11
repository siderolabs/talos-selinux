//! virtlockd, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// virtlockd, from the `libvirtd` extension.
pub(super) struct Virtlockd;

impl Entity for Virtlockd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
