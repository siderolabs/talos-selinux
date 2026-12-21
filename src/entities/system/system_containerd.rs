// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The system containerd.

use crate::{
    classes::permissions::process2::Process2Permissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, filesystem::FilesystemAccess, processes::ProcessAccess,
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
                // Signal the containers it runs.
                ProcessAccess::signal(D::SystemContainerd, CD::SystemContainer),
            ],
            filesystem: vec![
                // Its runtime files live in /run, a tmpfs.
                FilesystemAccess::associate(D::SysContainerdRun, D::Tmpfs),
            ],
            ..Default::default()
        }
    }
}
