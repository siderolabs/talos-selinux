// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! apid, trustd, the installer and the debug container.

use crate::entities::{Entity, policy::EntityPolicy};

/// apid, trustd, the installer and the debug container.
pub(super) struct SystemContainers;

impl Entity for SystemContainers {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
