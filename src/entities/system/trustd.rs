// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! trustd, which issues certificates to other nodes.

use crate::{
    classes::permissions::dir::DirPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess, ipc::Ipc, network::Network},
    },
};

/// trustd, which issues certificates to other nodes, a system container the
/// system containerd starts in trustd_t from machined's own executable.
pub(super) struct Trustd;

impl Entity for Trustd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Its root directory, /system/libexec/trustd, and the
                // directory of the runtime socket, under /system/run.
                FileAccess::allow(D::Trustd, D::System, [DirPermissions::Search]),
                FileAccess::allow(D::Trustd, D::SystemRun, [DirPermissions::Search]),
            ],
            ipc: vec![
                // Talk to machined over the runtime socket it serves its
                // resource API to trustd on, which machined creates and owns.
                Ipc::connect_stream(D::Trustd, D::Init, D::TrustdRuntimeSocket),
            ],
            network: vec![
                // Serve certificate requests from other nodes. It connects
                // to nothing itself.
                Network::open_tcp_listener(D::Trustd),
            ],
            ..Default::default()
        }
    }
}
