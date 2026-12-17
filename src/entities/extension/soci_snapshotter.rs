// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! soci-snapshotter-grpc, from the `soci-snapshotter` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// soci-snapshotter-grpc, from the `soci-snapshotter` extension.
pub(super) struct SociSnapshotter;

impl Entity for SociSnapshotter {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
