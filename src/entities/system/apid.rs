// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! apid, the Talos API server.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, ipc::Ipc},
    },
};

/// apid, the Talos API server, a system container the system containerd
/// starts in apid_t from machined's own executable.
///
/// TODO: Talos lets apid_t label the sockets it creates under /system and
/// /system/run (its API socket, and the runtime socket machined serves its
/// resource API to it on): `sock_file (relabelfrom)` on system_t and
/// system_run_t, and `sock_file (relabelto)` on apid_socket_t and
/// apid_runtime_socket_t. [`Relabel`](crate::entities::policy::relabel::Relabel)
/// covers every filesystem class, so these wait on a relabel limited to
/// socket files.
///
/// TODO: Talos also grants apid_t `fs_classes (rw)` on system_t and
/// system_run_t (to create its sockets), on apid_socket_t and
/// apid_runtime_socket_t (the sockets themselves), and on machine_socket_t.
/// Those wait on the `fs_classes` classmap.
pub(super) struct Apid;

impl Entity for Apid {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::Apid, D::Init, D::MachineSocket),
            ],
            ..Default::default()
        }
    }
}
