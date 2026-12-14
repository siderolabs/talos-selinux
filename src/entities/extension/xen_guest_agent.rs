// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! xen-guest-agent, from the `xen-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// xen-guest-agent, from the `xen-guest-agent` extension.
pub(super) struct XenGuestAgent;

impl Entity for XenGuestAgent {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
