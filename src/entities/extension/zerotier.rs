// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! zerotier-one, from the `zerotier` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// zerotier-one, from the `zerotier` extension.
pub(super) struct Zerotier;

impl Entity for Zerotier {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
