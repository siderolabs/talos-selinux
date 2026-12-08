//! libvirt/qemu virtual machines.

use crate::entities::{Entity, statement::EntityStatement};

/// libvirt/qemu virtual machines.
pub(super) struct Virt;

impl Entity for Virt {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
