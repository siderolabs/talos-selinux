// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! cloudflared, from the `cloudflared` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// cloudflared, from the `cloudflared` extension.
pub(super) struct Cloudflared;

impl Entity for Cloudflared {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
