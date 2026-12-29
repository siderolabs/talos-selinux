// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by every process outside a container (`host_p`).

use crate::{
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess},
    },
};

/// Rules shared by every process outside a container.
pub(super) struct Host;

impl Entity for Host {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Load the shared libraries of the rootfs.
                FileAccess::lib_read(CD::Host, D::Lib),
            ],
            ..Default::default()
        }
    }
}
