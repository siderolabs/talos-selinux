// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The `talosctl debug` container.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::permissions::{
        capability2::Capability2Permissions, filesystem::FilesystemPermissions,
        key::KeyPermissions, system::SystemPermissions,
    },
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, filesystem::FilesystemAccess, kernel::KernelAccess,
            privileges::Privilege,
        },
    },
};

/// The `talosctl debug` container, a system container the system containerd
/// starts in debug_t from its image under /system/var.
///
/// TODO: Talos also grants debug_t `fs_classes (rw)` on system_var_t (its
/// own image), log_f, ephemeral_t, devpts_t, cni_conf_t, kubelet_state_t and
/// cgroup_t, and `fs_classes (ro)` on module_t, nsfs_t, sys_module_t, and
/// any_p and kernel_t (to navigate procfs and monitor processes). Those wait
/// on the `fs_classes` classmap, and log_f on file attributes.
pub(super) struct DebugContainer;

impl Entity for DebugContainer {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run the programs in its own image, without leaving debug_t.
                // Entering debug_t from the image is the system containerd's
                // exec.
                Exec::own(D::Debug, D::SystemVar),
            ],
            privileges: vec![
                // Read the kernel log.
                Privilege::allow(D::Debug, [Capability2Permissions::Syslog]),
            ],
            filesystem: vec![
                // Mount, inspect and watch filesystems, and manage their
                // quotas.
                FilesystemAccess::allow(
                    D::Debug,
                    D::Fs,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::QuotaGet,
                        FilesystemPermissions::QuotaMod,
                        FilesystemPermissions::Remount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::Watch,
                    ],
                ),
            ],
            kernel: vec![
                // Everything on its own keyrings.
                KernelAccess::allow(D::Debug, Target::SelfDomain, KeyPermissions::iter()),
                // Read the kernel log.
                KernelAccess::allow(D::Debug, D::Kernel, [SystemPermissions::SyslogRead]),
            ],
            ..Default::default()
        }
    }
}
