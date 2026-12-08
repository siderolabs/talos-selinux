//! The sandbox namespace launcher.

use strum::IntoEnumIterator;

use crate::{
    classes::{
        dir::DirPermissions, fd::FdPermissions, file::FilePermissions,
        filesystem::FilesystemPermissions, key::KeyPermissions, lnk_file::LnkFilePermissions,
        process::ProcessPermissions, process2::Process2Permissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement, system::service_entry},
};

/// sandboxd, PID 1 of the sandbox PID and mount namespace.
///
/// It launches the CRI, the kubelet and the pods into it, so it gets
/// machined's rights over the service domains, and none of machined's wider
/// machine management.
pub(super) struct Sandboxd;

impl Entity for Sandboxd {
    fn statements(&self) -> Vec<EntityStatement> {
        [
            service_entry(Domain::Sandboxd, Domain::InitExec),
            vec![
                // Start services in their own domains, and stop them.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [
                        ProcessPermissions::Transition,
                        ProcessPermissions::Signal,
                        ProcessPermissions::SigKill,
                    ],
                ),
                // The service binaries are on the NOSUID rootfs squashfs.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Everything else on a service's process but ptrace
                // (`process_classes (full)`).
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    ProcessPermissions::iter()
                        .filter(|permission| *permission != ProcessPermissions::Ptrace),
                ),
                // The services' /proc entries, e.g. to set their OOM
                // score (subset: file, dir, lnk_file).
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Use the file descriptors services hand back.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [FdPermissions::Use],
                ),
                // Manage the services' keyrings.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    CompositeDomain::Service,
                    [
                        KeyPermissions::View,
                        KeyPermissions::Read,
                        KeyPermissions::Write,
                        KeyPermissions::Search,
                        KeyPermissions::Link,
                        KeyPermissions::SetAttr,
                        KeyPermissions::Create,
                    ],
                ),
                // TODO: `(allow sandboxd_t service_exec_f (file (execute)))`
                // and `(allow sandboxd_t service_exec_f (fs_classes (ro)))`,
                // which let sandboxd execute the service binaries, need
                // the service_exec_f file attribute.
                //
                // Anchor the namespace: replace the host procfs with one
                // scoped to the new PID namespace.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    Domain::Procfs,
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Remount,
                        FilesystemPermissions::Unmount,
                    ],
                ),
                // Once the host procfs is detached, the mountpoint is the
                // rootfs's /proc directory, also procfs_t.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    Domain::Procfs,
                    [DirPermissions::MountOn],
                ),
                // The control and per-service sockets, which machined
                // creates.
                EntityStatement::allow(
                    Domain::Sandboxd,
                    Domain::Init,
                    [
                        UnixStreamSocketPermissions::Read,
                        UnixStreamSocketPermissions::Write,
                        UnixStreamSocketPermissions::GetAttr,
                        UnixStreamSocketPermissions::GetOpt,
                        UnixStreamSocketPermissions::SetOpt,
                        UnixStreamSocketPermissions::Shutdown,
                    ],
                ),
                // A launched service inherits sandboxd's file
                // descriptors across execve.
                EntityStatement::allow(
                    CompositeDomain::Service,
                    Domain::Sandboxd,
                    [FdPermissions::Use],
                ),
                // machined signals services through the pidfds sandboxd
                // opens and passes back over the control socket.
                EntityStatement::allow(Domain::Init, Domain::Sandboxd, [FdPermissions::Use]),
            ],
        ]
        .concat()
    }
}
