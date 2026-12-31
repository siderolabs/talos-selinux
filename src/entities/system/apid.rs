// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! apid, the Talos API server.

use crate::{
    classes::permissions::dir::DirPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess, ipc::Ipc, network::Network},
    },
};

/// apid, the Talos API server, a system container the system containerd
/// starts in apid_t from machined's own executable.
///
/// It listens on TCP only. Both unix sockets it uses are created and labeled
/// by machined.
pub(super) struct Apid;

impl Entity for Apid {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Its root directory, /system/libexec/apid, and the
                // directories of the sockets, under /system/run.
                FileAccess::allow(D::Apid, D::System, [DirPermissions::Search]),
                FileAccess::allow(D::Apid, D::SystemRun, [DirPermissions::Search]),
            ],
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::Apid, D::Init, D::MachineSocket),
                // And over the runtime socket it serves its resource API to
                // apid on.
                Ipc::connect_stream(D::Apid, D::Init, D::ApidRuntimeSocket),
            ],
            network: vec![
                // Serve the Talos API.
                Network::open_tcp_listener(D::Apid),
                // Forward requests to the apid of other nodes, and look up
                // their names.
                Network::open_tcp_socket(D::Apid),
                Network::open_udp_socket(D::Apid),
            ],
            ..Default::default()
        }
    }
}
