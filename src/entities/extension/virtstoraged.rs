//! virtstoraged, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// virtstoraged, from the `libvirtd` extension.
pub(super) struct Virtstoraged;

impl Entity for Virtstoraged {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
