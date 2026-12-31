// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The system containerd.
//!
//! What it shares with the CRI containerd is in the `Containerds` composite
//! entity.

use crate::{
    classes::{
        ObjectClass, PermissionSet,
        permissions::{
            dir::DirPermissions, fifo_file::FifoFilePermissions, file::FilePermissions,
            key::KeyPermissions, lnk_file::LnkFilePermissions, process::ProcessPermissions,
            process2::Process2Permissions, sock_file::SockFilePermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, create::Create, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, kernel::KernelAccess, processes::ProcessAccess,
        },
    },
};

/// The system containerd.
pub(super) struct SystemContainerd;

impl Entity for SystemContainerd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Start apid and trustd, from machined's own executable in
                // the rootfs. Both share it, so containerd asks for each.
                Exec::requested(D::SystemContainerd, D::InitExec, D::Apid),
                Exec::requested(D::SystemContainerd, D::InitExec, D::Trustd),
                // Start containers from images unpacked under /system/var.
                // The talosctl debug container lands in debug_t unless
                // containerd asks for the installer.
                Exec::auto(D::SystemContainerd, D::SystemVar, D::Debug),
                Exec::requested(D::SystemContainerd, D::SystemVar, D::Installer),
                // Run its shims and runc, which share its executable type.
                Exec::own(D::SystemContainerd, D::ContainerdExec),
                // Unpack images with igzip on amd64, and pigz on arm64.
                Exec::own(D::SystemContainerd, D::BinExec),
            ],
            processes: vec![
                // Containers may run with no_new_privs, and their files may
                // be on a nosuid mount.
                ProcessAccess::allow(
                    D::SystemContainerd,
                    CD::SystemContainer,
                    [
                        Process2Permissions::NnpTransition,
                        Process2Permissions::NoSuidTransition,
                    ],
                ),
                // Manage the containers it runs, short of tracing them.
                ProcessAccess::allow(
                    D::SystemContainerd,
                    CD::SystemContainer,
                    ProcessPermissions::into_set()
                        .difference(&[ProcessPermissions::Ptrace].into())
                        .copied(),
                ),
                // They inherit its file descriptors.
                ProcessAccess::use_fds(CD::SystemContainer, D::SystemContainerd),
            ],
            files: vec![
                // The /proc entries of the containers it runs, e.g. to join
                // their namespaces and set their OOM score.
                FileAccess::read(D::SystemContainerd, CD::SystemContainer),
                FileAccess::manage(D::SystemContainerd, CD::SystemContainer),
                // Find the host binaries it runs.
                FileAccess::read(D::SystemContainerd, D::BinExec),
                // The containers' logs, under /system.
                FileAccess::manage(D::SystemContainerd, D::System),
                // Its images and snapshots, under /system/var.
                FileAccess::manage(D::SystemContainerd, D::SystemVar),
                FileAccess::allow(D::SystemContainerd, D::SystemVar, [FilePermissions::Link]),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SystemVar,
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Rename,
                        LnkFilePermissions::SetAttr,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                // Relabel them. The type can stay system_var_t, which a
                // Relabel rule can't express.
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SystemVar,
                    [DirPermissions::RelabelFrom, DirPermissions::RelabelTo],
                ),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SystemVar,
                    [FilePermissions::RelabelFrom, FilePermissions::RelabelTo],
                ),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SystemVar,
                    [
                        LnkFilePermissions::RelabelFrom,
                        LnkFilePermissions::RelabelTo,
                    ],
                ),
                // Its runtime files, under /system/run and /run: the state of
                // its shims, and the links and stdio pipes of the containers.
                FileAccess::manage(D::SystemContainerd, D::SystemRun),
                FileAccess::manage(D::SystemContainerd, D::Run),
                FileAccess::manage(D::SystemContainerd, D::SysContainerdRun),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SysContainerdRun,
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SysContainerdRun,
                    [
                        FifoFilePermissions::Create,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Ioctl,
                        FifoFilePermissions::Open,
                        FifoFilePermissions::Read,
                        FifoFilePermissions::SetAttr,
                        FifoFilePermissions::Unlink,
                        FifoFilePermissions::Write,
                    ],
                ),
                // Its own API socket, and those of its shims.
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SysContainerdSocket,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // A socket it creates in its runtime directory keeps the
                // directory's type.
                FileAccess::allow(
                    D::SystemContainerd,
                    D::SysContainerdRun,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // Its shims' sockets can be in /run/containerd, which both
                // containerds use, and is labeled for the CRI containerd.
                FileAccess::manage(D::SystemContainerd, D::PodContainerdRun),
                FileAccess::allow(
                    D::SystemContainerd,
                    D::PodContainerdRun,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // Pseudo-terminals, for `talosctl debug`.
                FileAccess::manage(D::SystemContainerd, D::Devpts),
                // The pipes it hands the containers it runs: stdio and the
                // runc exec fifo.
                FileAccess::allow(
                    CD::SystemContainer,
                    D::SystemContainerd,
                    [
                        FifoFilePermissions::Append,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Ioctl,
                        FifoFilePermissions::Map,
                        FifoFilePermissions::Open,
                        FifoFilePermissions::Read,
                        FifoFilePermissions::Rename,
                        FifoFilePermissions::SetAttr,
                        FifoFilePermissions::Watch,
                        FifoFilePermissions::Write,
                    ],
                ),
            ],
            create: vec![
                // What it creates in /run is sys_containerd_run_t...
                Create::auto(
                    D::SystemContainerd,
                    D::Run,
                    [
                        ObjectClass::File,
                        ObjectClass::Dir,
                        ObjectClass::LnkFile,
                        ObjectClass::ChrFile,
                        ObjectClass::BlkFile,
                        ObjectClass::FifoFile,
                    ],
                    D::SysContainerdRun,
                ),
                // ...except for its shims' sockets, which are
                // sys_containerd_socket_t, as is its API socket in /system.
                Create::auto(
                    D::SystemContainerd,
                    D::Run,
                    [ObjectClass::SockFile],
                    D::SysContainerdSocket,
                ),
                Create::auto(
                    D::SystemContainerd,
                    D::System,
                    [ObjectClass::SockFile],
                    D::SysContainerdSocket,
                ),
            ],
            devices: vec![
                // Pseudo-terminals, for `talosctl debug`.
                DeviceAccess::read_write_chr(D::SystemContainerd, D::Devpts),
            ],
            filesystem: vec![
                // Its runtime files and sockets live in /run and /system,
                // which are tmpfs.
                FilesystemAccess::associate(D::SysContainerdRun, D::Tmpfs),
                FilesystemAccess::associate(D::SysContainerdSocket, D::Tmpfs),
            ],
            kernel: vec![
                // Manage the containers' keyrings.
                KernelAccess::allow(
                    D::SystemContainerd,
                    CD::SystemContainer,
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
            ],
            ..Default::default()
        }
    }
}
