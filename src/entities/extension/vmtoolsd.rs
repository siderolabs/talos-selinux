// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.
pub(super) struct Vmtoolsd;

impl Entity for Vmtoolsd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
