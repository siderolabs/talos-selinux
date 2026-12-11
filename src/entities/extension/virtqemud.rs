//! virtqemud, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// virtqemud, from the `libvirtd` extension.
pub(super) struct Virtqemud;

impl Entity for Virtqemud {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
