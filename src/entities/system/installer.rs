// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The Talos installer.

use crate::{
    classes::permissions::filesystem::FilesystemPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, filesystem::FilesystemAccess, ipc::Ipc},
    },
};

/// The Talos installer, a system container the system containerd starts in
/// installer_t from its image under /system/var.
///
/// TODO: Talos also grants installer_t `fs_classes (rw)` on system_var_t
/// (its own image), foreign_fs_t and unlabeled_t (/boot and the ESP),
/// efivarfs_t (efibootmgr, installing in UEFI mode) and sysfs_t (repairing
/// the ESP range of an MD boot array on upgrade, /sys/block/mdN/md/sync_*).
/// Those wait on the `fs_classes` classmap.
pub(super) struct Installer;

impl Entity for Installer {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run the programs in its own image, without leaving
                // installer_t. Entering installer_t from the image is the
                // system containerd's exec.
                Exec::own(D::Installer, D::SystemVar),
            ],
            filesystem: vec![
                // Mount and unmount /boot and the ESP.
                FilesystemAccess::allow(
                    D::Installer,
                    D::Fs,
                    [FilesystemPermissions::Mount, FilesystemPermissions::Unmount],
                ),
            ],
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::Installer, D::Init, D::MachineSocket),
            ],
            ..Default::default()
        }
    }
}
