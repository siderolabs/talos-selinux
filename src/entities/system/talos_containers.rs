// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! `ContainerConfig` containers.

use crate::{
    classes::permissions::dir::DirPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, files::FileAccess, ipc::Ipc},
    },
};

/// `ContainerConfig` containers.
pub(super) struct TalosContainers;

impl Entity for TalosContainers {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run the programs in the container's own files, without
                // leaving the container's domain.
                Exec::own(D::Taloscontainer, D::PodFile),
                Exec::own(D::TaloscontainerMachined, D::PodFile),
            ],
            files: vec![
                // Containers that asked for machined access reach the socket
                // under /system/run (subset: dir).
                FileAccess::allow(
                    D::TaloscontainerMachined,
                    D::SystemRun,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
            ],
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::TaloscontainerMachined, D::Init, D::MachineSocket),
            ],
            ..Default::default()
        }
    }
}
