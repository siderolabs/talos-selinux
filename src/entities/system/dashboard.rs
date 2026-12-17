// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The console dashboard.

use crate::{
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, lnk_file::LnkFilePermissions,
    },
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, devices::DeviceAccess, files::FileAccess, ipc::Ipc},
    },
};

/// The console dashboard.
pub(super) struct Dashboard;

impl Entity for Dashboard {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // The TTY's directory (subset: dir).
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
                // The machine ID and similar (subset: file, dir, lnk_file).
                FileAccess::allow(
                    D::Dashboard,
                    D::Etc,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    D::Dashboard,
                    D::Etc,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                FileAccess::allow(
                    D::Dashboard,
                    D::Etc,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
            ],
            devices: vec![
                // The TTY (subset: chr_file).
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
