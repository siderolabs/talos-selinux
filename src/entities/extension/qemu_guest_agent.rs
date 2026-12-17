// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! qemu-ga, from the `qemu-guest-agent` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// qemu-ga, from the `qemu-guest-agent` extension.
pub(super) struct QemuGuestAgent;

impl Entity for QemuGuestAgent {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
