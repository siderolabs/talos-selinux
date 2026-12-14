// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! rpcbind, from the `nfs-utils` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// rpcbind, from the `nfs-utils` extension.
pub(super) struct Rpcbind;

impl Entity for Rpcbind {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
