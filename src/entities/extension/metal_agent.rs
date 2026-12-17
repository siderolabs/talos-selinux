// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! talos-metal-agent, from the `metal-agent` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// talos-metal-agent, from the `metal-agent` extension.
pub(super) struct MetalAgent;

impl Entity for MetalAgent {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
