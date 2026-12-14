// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! `ContainerConfig` containers.

use crate::{
    classes::permissions::{
        dir::DirPermissions, sock_file::SockFilePermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement as ES},
};

/// `ContainerConfig` containers.
pub(super) struct TalosContainers;

impl Entity for TalosContainers {
    fn statements(&self) -> Vec<ES> {
        vec![
            // Containers that asked for machined access reach the
            // socket under /system/run (subset: dir).
            ES::allow(
                Domain::TaloscontainerMachined,
                Domain::SystemRun,
                [
                    DirPermissions::GetAttr,
                    DirPermissions::Open,
                    DirPermissions::Read,
                    DirPermissions::Search,
                ],
            ),
            // Talk to machined: write the socket file (subset:
            // sock_file)...
            ES::allow(
                Domain::TaloscontainerMachined,
                Domain::MachineSocket,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            // ...and connect to the domain listening on it.
            ES::allow(
                Domain::TaloscontainerMachined,
                Domain::Init,
                [UnixStreamSocketPermissions::ConnectTo],
            ),
        ]
    }
}
