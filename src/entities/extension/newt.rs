// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! newt, from the `newt` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// newt, from the `newt` extension.
pub(super) struct Newt;

impl Entity for Newt {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
