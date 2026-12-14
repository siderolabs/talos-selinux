// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! soci-snapshotter-grpc, from the `soci-snapshotter` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// soci-snapshotter-grpc, from the `soci-snapshotter` extension.
pub(super) struct SociSnapshotter;

impl Entity for SociSnapshotter {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
