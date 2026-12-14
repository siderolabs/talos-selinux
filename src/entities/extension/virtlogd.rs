// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! virtlogd, from the `libvirtd` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// virtlogd, from the `libvirtd` extension.
pub(super) struct Virtlogd;

impl Entity for Virtlogd {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
