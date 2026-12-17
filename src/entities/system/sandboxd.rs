// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The sandbox namespace launcher.

use strum::IntoEnumIterator;

use crate::{
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, filesystem::FilesystemPermissions,
        key::KeyPermissions, lnk_file::LnkFilePermissions, process::ProcessPermissions,
        process2::Process2Permissions, unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, files::FileAccess, ipc::Ipc, kernel::KernelAccess,
            processes::ProcessAccess,
        },
    },
};

/// sandboxd, PID 1 of the sandbox PID and mount namespace.
///
/// It launches the CRI, the kubelet and the pods into it, so it gets
/// machined's rights over the domains it starts (`sandbox_p`), and none of
/// machined's wider machine management.
pub(super) struct Sandboxd;

impl Entity for Sandboxd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            processes: vec![
                // TODO: `(allow sandboxd_t service_exec_f (file (execute)))`
                // and `(allow sandboxd_t service_exec_f (fs_classes (ro)))`,
                // which let sandboxd execute the service binaries, need the
                // service_exec_f file attribute.
                //
                // Start services in their own domains, and stop them.
                ProcessAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    [
                        ProcessPermissions::Transition,
                        ProcessPermissions::Signal,
                        ProcessPermissions::SigKill,
                    ],
                ),
                // The service binaries are on the NOSUID rootfs squashfs.
                ProcessAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Everything else on a service's process but ptrace
                // (`process_classes (full)`).
                ProcessAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    ProcessPermissions::iter()
                        .filter(|permission| *permission != ProcessPermissions::Ptrace),
                ),
                // A launched service inherits sandboxd's file descriptors
                // across execve.
                ProcessAccess::use_fds(CD::Sandbox, D::Sandboxd),
                // Use the file descriptors services hand back.
                ProcessAccess::use_fds(D::Sandboxd, CD::Sandbox),
                // machined signals services through the pidfds sandboxd opens
                // and passes back over the control socket.
                ProcessAccess::use_fds(D::Init, D::Sandboxd),
            ],
            files: vec![
                // The services' /proc entries, e.g. to set their OOM score
                // (subset: file, dir, lnk_file).
                FileAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                FileAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Once the host procfs is detached, the mountpoint is the
                // rootfs's /proc directory, also procfs_t.
                FileAccess::allow(D::Sandboxd, D::Procfs, [DirPermissions::MountOn]),
            ],
            ipc: vec![
                // The control and per-service sockets, which machined
                // creates.
                Ipc::allow(
                    D::Sandboxd,
                    D::Init,
                    [
                        UnixStreamSocketPermissions::Read,
                        UnixStreamSocketPermissions::Write,
                        UnixStreamSocketPermissions::GetAttr,
                        UnixStreamSocketPermissions::GetOpt,
                        UnixStreamSocketPermissions::SetOpt,
                        UnixStreamSocketPermissions::Shutdown,
                    ],
                ),
            ],
            kernel: vec![
                // Manage the services' keyrings.
                KernelAccess::allow(
                    D::Sandboxd,
                    CD::Sandbox,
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
                // Anchor the namespace: replace the host procfs with one
                // scoped to the new PID namespace.
                KernelAccess::allow(
                    D::Sandboxd,
                    D::Procfs,
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Remount,
                        FilesystemPermissions::Unmount,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
