// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! zfs-service, from the `zfs` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// zfs-service, from the `zfs` extension.
pub(super) struct ZfsService;

impl Entity for ZfsService {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
