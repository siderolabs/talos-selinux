// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! cachefilesd, from the `cachefilesd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// cachefilesd, from the `cachefilesd` extension.
pub(super) struct Cachefilesd;

impl Entity for Cachefilesd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
