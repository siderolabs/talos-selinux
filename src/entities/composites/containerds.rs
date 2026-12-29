// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by both containerds (`containerd_p`).
//!
//! What each one runs, and the files it keeps, are in the system containerd
//! and pod containerd system entities.

use crate::{
    cil::Target,
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, key::KeyPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, files::FileAccess, filesystem::FilesystemAccess, ipc::Ipc,
            kernel::KernelAccess,
        },
    },
};

/// Rules shared by both containerds.
pub(super) struct Containerds;

impl Entity for Containerds {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Read overlayfs's module parameters.
                FileAccess::read(CD::Containerd, D::SysModule),
                // Manage the containers' cgroups and namespaces.
                FileAccess::manage(CD::Containerd, D::Cgroup),
                FileAccess::manage(CD::Containerd, D::Nsfs),
                // TODO: containers can have mounts over, and mask, files of
                // any type, which needs file attributes.
                //
                // Mount over any filesystem, such as to mask parts of /proc
                // and /sys...
                FileAccess::allow(CD::Containerd, CD::Filesystem, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Containerd, CD::Filesystem, [FilePermissions::MountOn]),
                // ...over the runtime directories containers' root
                // filesystems are mounted in...
                FileAccess::allow(
                    CD::Containerd,
                    D::SysContainerdRun,
                    [DirPermissions::MountOn],
                ),
                FileAccess::allow(
                    CD::Containerd,
                    D::PodContainerdRun,
                    [DirPermissions::MountOn],
                ),
                // ...over the files of those root filesystems...
                FileAccess::allow(CD::Containerd, D::SystemVar, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Containerd, D::SystemVar, [FilePermissions::MountOn]),
                FileAccess::allow(
                    CD::Containerd,
                    D::ContainerdState,
                    [DirPermissions::MountOn],
                ),
                FileAccess::allow(
                    CD::Containerd,
                    D::ContainerdState,
                    [FilePermissions::MountOn],
                ),
                FileAccess::allow(CD::Containerd, D::PodFile, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Containerd, D::PodFile, [FilePermissions::MountOn]),
                // ...over /etc and the files in it...
                FileAccess::allow(CD::Containerd, D::Etc, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Containerd, D::Etc, [FilePermissions::MountOn]),
                // ...and over those of volumes, for volumes nested in others.
                FileAccess::allow(CD::Containerd, D::KubeletState, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Containerd, D::KubeletState, [FilePermissions::MountOn]),
            ],
            filesystem: vec![
                // Mount and unmount the containers' filesystems.
                FilesystemAccess::mount(CD::Containerd, CD::Filesystem),
            ],
            ipc: vec![
                // Talk to its shims, which run in its own domain.
                Ipc::allow(
                    CD::Containerd,
                    Target::SelfDomain,
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
            ],
            kernel: vec![
                // Manage its own keyrings.
                KernelAccess::allow(
                    CD::Containerd,
                    Target::SelfDomain,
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
