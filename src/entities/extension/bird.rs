// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! bird, from the `bird2` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// bird, from the `bird2` extension.
pub(super) struct Bird;

impl Entity for Bird {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
