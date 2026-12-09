//! xen-guest-agent, from the `xen-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// xen-guest-agent, from the `xen-guest-agent` extension.
pub(super) struct XenGuestAgent;

impl Entity for XenGuestAgent {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
