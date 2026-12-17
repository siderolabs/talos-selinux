// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! lldpd, from the `lldpd` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// lldpd, from the `lldpd` extension.
pub(super) struct Lldpd;

impl Entity for Lldpd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
