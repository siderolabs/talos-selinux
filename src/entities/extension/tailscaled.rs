// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! tailscaled, from the `tailscale` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// tailscaled, from the `tailscale` extension.
pub(super) struct Tailscaled;

impl Entity for Tailscaled {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
