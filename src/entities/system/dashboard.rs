// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The console dashboard.

use crate::{
    classes::permissions::{dir::DirPermissions, fifo_file::FifoFilePermissions},
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, files::FileAccess, ipc::Ipc,
            processes::ProcessAccess,
        },
    },
};

/// The console dashboard.
pub(super) struct Dashboard;

impl Entity for Dashboard {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            processes: vec![
                // machined opens the TTY, and hands it over as stdin and
                // stdout.
                ProcessAccess::use_fds(D::Dashboard, D::Init),
            ],
            files: vec![
                // The TTY's directory.
                FileAccess::allow(
                    D::Dashboard,
                    D::Device,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // The directories of machined's API socket, under
                // /system/run.
                FileAccess::allow(D::Dashboard, D::System, [DirPermissions::Search]),
                FileAccess::allow(D::Dashboard, D::SystemRun, [DirPermissions::Search]),
                // Its log is a pipe to machined.
                FileAccess::allow(
                    D::Dashboard,
                    D::Init,
                    [
                        FifoFilePermissions::Append,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Write,
                    ],
                ),
            ],
            devices: vec![
                // The TTY.
                DeviceAccess::read_write_chr(D::Dashboard, D::Device),
            ],
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::Dashboard, D::Init, D::MachineSocket),
            ],
            ..Default::default()
        }
    }
}
