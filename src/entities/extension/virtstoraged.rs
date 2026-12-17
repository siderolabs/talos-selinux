// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! virtstoraged, from the `libvirtd` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// virtstoraged, from the `libvirtd` extension.
pub(super) struct Virtstoraged;

impl Entity for Virtstoraged {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
