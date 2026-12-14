// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! nfs-server, from the `nfs-server` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// nfs-server, from the `nfs-server` extension.
pub(super) struct NfsServer;

impl Entity for NfsServer {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
