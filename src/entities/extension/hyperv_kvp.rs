// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! hv_kvp_daemon, from the `hyperv-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// hv_kvp_daemon, from the `hyperv-guest-agent` extension.
pub(super) struct HypervKvp;

impl Entity for HypervKvp {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
