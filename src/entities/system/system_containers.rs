// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! apid, trustd, the installer and the debug container.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// apid, trustd, the installer and the debug container.
pub(super) struct SystemContainers;

impl Entity for SystemContainers {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
