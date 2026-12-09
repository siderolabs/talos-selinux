//! qemu-ga, from the `qemu-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// qemu-ga, from the `qemu-guest-agent` extension.
pub(super) struct QemuGuestAgent;

impl Entity for QemuGuestAgent {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
