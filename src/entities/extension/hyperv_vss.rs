//! hv_vss_daemon, from the `hyperv-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// hv_vss_daemon, from the `hyperv-guest-agent` extension.
pub(super) struct HypervVss;

impl Entity for HypervVss {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
