//! The console dashboard.

use crate::{
    classes::{
        chr_file::ChrFilePermissions, dir::DirPermissions, file::FilePermissions,
        lnk_file::LnkFilePermissions, sock_file::SockFilePermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement, system::service_entry},
};

/// The console dashboard.
pub(super) struct Dashboard;

impl Entity for Dashboard {
    fn statements(&self) -> Vec<EntityStatement> {
        [
            service_entry(Domain::Dashboard, Domain::InitExec),
            vec![
                // The TTY (subset: chr_file, dir).
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Device,
                    [
                        ChrFilePermissions::GetAttr,
                        ChrFilePermissions::Ioctl,
                        ChrFilePermissions::Open,
                        ChrFilePermissions::Read,
                        ChrFilePermissions::Write,
                    ],
                ),
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Device,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // The machine ID and similar (subset: file, dir,
                // lnk_file).
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Etc,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Etc,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Etc,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Talk to machined: write the socket file (subset:
                // sock_file)...
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::MachineSocket,
                    [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                ),
                // ...and connect to the domain listening on it.
                EntityStatement::allow(
                    Domain::Dashboard,
                    Domain::Init,
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
            ],
        ]
        .concat()
    }
}
