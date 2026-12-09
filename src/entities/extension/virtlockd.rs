//! virtlockd, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// virtlockd, from the `libvirtd` extension.
pub(super) struct Virtlockd;

impl Entity for Virtlockd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
