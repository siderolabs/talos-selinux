// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The sandbox namespace launcher.

use strum::IntoEnumIterator;

use crate::{
    classes::permissions::{
        dir::DirPermissions, fd::FdPermissions, file::FilePermissions,
        filesystem::FilesystemPermissions, key::KeyPermissions, lnk_file::LnkFilePermissions,
        process::ProcessPermissions, process2::Process2Permissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{Entity, statement::EntityStatement as ES},
};

/// sandboxd, PID 1 of the sandbox PID and mount namespace.
///
/// It launches the CRI, the kubelet and the pods into it, so it gets
/// machined's rights over the domains it starts (`sandbox_p`), and none of
/// machined's wider machine management.
pub(super) struct Sandboxd;

impl Entity for Sandboxd {
    fn statements(&self) -> Vec<ES> {
        vec![
            // TODO: `(allow sandboxd_t service_exec_f (file (execute)))` and
            // `(allow sandboxd_t service_exec_f (fs_classes (ro)))`, which let
            // sandboxd execute the service binaries, need the service_exec_f
            // file attribute.
            //
            // Start services in their own domains, and stop them.
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                [
                    ProcessPermissions::Transition,
                    ProcessPermissions::Signal,
                    ProcessPermissions::SigKill,
                ],
            ),
            // The service binaries are on the NOSUID rootfs squashfs.
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                [Process2Permissions::NoSuidTransition],
            ),
            // Everything else on a service's process but ptrace
            // (`process_classes (full)`).
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                ProcessPermissions::iter()
                    .filter(|permission| *permission != ProcessPermissions::Ptrace),
            ),
            // A launched service inherits sandboxd's file descriptors across
            // execve.
            ES::allow(CD::Sandbox, D::Sandboxd, [FdPermissions::Use]),
            // The services' /proc entries, e.g. to set their OOM score
            // (subset: file, dir, lnk_file).
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                [
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                    FilePermissions::Write,
                ],
            ),
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                [
                    DirPermissions::GetAttr,
                    DirPermissions::Open,
                    DirPermissions::Read,
                    DirPermissions::Search,
                ],
            ),
            ES::allow(
                D::Sandboxd,
                CD::Sandbox,
                [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
            ),
            // Use the file descriptors services hand back.
            ES::allow(D::Sandboxd, CD::Sandbox, [FdPermissions::Use]),
            // Manage the services' keyrings.
            ES::allow(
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
            // Anchor the namespace: replace the host procfs with one scoped
            // to the new PID namespace.
            ES::allow(
                D::Sandboxd,
                D::Procfs,
                [
                    FilesystemPermissions::Mount,
                    FilesystemPermissions::Remount,
                    FilesystemPermissions::Unmount,
                ],
            ),
            // Once the host procfs is detached, the mountpoint is the
            // rootfs's /proc directory, also procfs_t.
            ES::allow(D::Sandboxd, D::Procfs, [DirPermissions::MountOn]),
            // The control and per-service sockets, which machined creates.
            ES::allow(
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
            // machined signals services through the pidfds sandboxd opens
            // and passes back over the control socket.
            ES::allow(D::Init, D::Sandboxd, [FdPermissions::Use]),
        ]
    }
}
