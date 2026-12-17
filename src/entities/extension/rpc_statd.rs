// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! rpc.statd, from the `nfs-utils` extension.

use crate::entities::{Entity, policy::EntityPolicy};

/// rpc.statd, from the `nfs-utils` extension.
pub(super) struct RpcStatd;

impl Entity for RpcStatd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy::default()
    }
}
