//! hv_kvp_daemon, from the `hyperv-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// hv_kvp_daemon, from the `hyperv-guest-agent` extension.
pub(super) struct HypervKvp;

impl Entity for HypervKvp {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
