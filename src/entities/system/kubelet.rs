// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kubelet.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// The kubelet.
pub(super) struct Kubelet;

impl Entity for Kubelet {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
