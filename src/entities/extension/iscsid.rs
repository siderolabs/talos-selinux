// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! iscsid, from the `iscsi-tools` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// iscsid, from the `iscsi-tools` extension.
pub(super) struct Iscsid;

impl Entity for Iscsid {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
