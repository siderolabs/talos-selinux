// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! nebula, from the `nebula` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// nebula, from the `nebula` extension.
pub(super) struct Nebula;

impl Entity for Nebula {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
