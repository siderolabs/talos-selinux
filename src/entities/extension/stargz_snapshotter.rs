// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! containerd-stargz-grpc, from the `stargz-snapshotter` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// containerd-stargz-grpc, from the `stargz-snapshotter` extension.
pub(super) struct StargzSnapshotter;

impl Entity for StargzSnapshotter {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
