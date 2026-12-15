// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The console dashboard.

use crate::{
    classes::permissions::{
        chr_file::ChrFilePermissions, dir::DirPermissions, file::FilePermissions,
        lnk_file::LnkFilePermissions, sock_file::SockFilePermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain as D,
    entities::{Entity, statement::EntityStatement as ES},
};

/// The console dashboard.
pub(super) struct Dashboard;

impl Entity for Dashboard {
    fn statements(&self) -> Vec<ES> {
        vec![
            // The TTY (subset: chr_file, dir).
            ES::allow(
                D::Dashboard,
                D::Device,
                [
                    ChrFilePermissions::GetAttr,
                    ChrFilePermissions::Ioctl,
                    ChrFilePermissions::Open,
                    ChrFilePermissions::Read,
                    ChrFilePermissions::Write,
                ],
            ),
            ES::allow(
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
            ES::allow(
                D::Dashboard,
                D::Etc,
                [
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                ],
            ),
            ES::allow(
                D::Dashboard,
                D::Etc,
                [
                    DirPermissions::GetAttr,
                    DirPermissions::Open,
                    DirPermissions::Read,
                    DirPermissions::Search,
                ],
            ),
            ES::allow(
                D::Dashboard,
                D::Etc,
                [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
            ),
            // Talk to machined: write the socket file (subset: sock_file)...
            ES::allow(
                D::Dashboard,
                D::MachineSocket,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            // ...and connect to the domain listening on it.
            ES::allow(
                D::Dashboard,
                D::Init,
                [UnixStreamSocketPermissions::ConnectTo],
            ),
        ]
    }
}
