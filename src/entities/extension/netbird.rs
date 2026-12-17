// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! netbird, from the `netbird` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// netbird, from the `netbird` extension.
pub(super) struct Netbird;

impl Entity for Netbird {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
