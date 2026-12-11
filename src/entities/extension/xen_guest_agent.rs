//! xen-guest-agent, from the `xen-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// xen-guest-agent, from the `xen-guest-agent` extension.
pub(super) struct XenGuestAgent;

impl Entity for XenGuestAgent {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
