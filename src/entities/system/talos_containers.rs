//! `ContainerConfig` containers.

use crate::{
    classes::permissions::{
        dir::DirPermissions, sock_file::SockFilePermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// `ContainerConfig` containers.
pub(super) struct TalosContainers;

impl Entity for TalosContainers {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![
            // Containers that asked for machined access reach the
            // socket under /system/run (subset: dir).
            EntityStatement::allow(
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
            EntityStatement::allow(
                Domain::TaloscontainerMachined,
                Domain::MachineSocket,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            // ...and connect to the domain listening on it.
            EntityStatement::allow(
                Domain::TaloscontainerMachined,
                Domain::Init,
                [UnixStreamSocketPermissions::ConnectTo],
            ),
        ]
    }
}
