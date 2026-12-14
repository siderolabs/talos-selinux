// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! upsmon, from the `nut-client` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// upsmon, from the `nut-client` extension.
pub(super) struct Upsmon;

impl Entity for Upsmon {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
