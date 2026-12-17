// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! nvidia-persistenced, from the `nvidia-container-toolkit` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// nvidia-persistenced, from the `nvidia-container-toolkit` extension.
pub(super) struct NvidiaPersistenced;

impl Entity for NvidiaPersistenced {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
