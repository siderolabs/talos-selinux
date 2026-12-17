// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! hv_vss_daemon, from the `hyperv-guest-agent` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// hv_vss_daemon, from the `hyperv-guest-agent` extension.
pub(super) struct HypervVss;

impl Entity for HypervVss {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
