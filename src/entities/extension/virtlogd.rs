//! virtlogd, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// virtlogd, from the `libvirtd` extension.
pub(super) struct Virtlogd;

impl Entity for Virtlogd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
