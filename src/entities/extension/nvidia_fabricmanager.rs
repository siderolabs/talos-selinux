// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.
pub(super) struct NvidiaFabricmanager;

impl Entity for NvidiaFabricmanager {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
