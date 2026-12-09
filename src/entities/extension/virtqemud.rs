//! virtqemud, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// virtqemud, from the `libvirtd` extension.
pub(super) struct Virtqemud;

impl Entity for Virtqemud {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
