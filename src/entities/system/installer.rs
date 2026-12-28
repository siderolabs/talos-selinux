// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The Talos installer.

use crate::{
    cil::Target,
    classes::permissions::{
        blk_file::BlkFilePermissions, dir::DirPermissions, file::FilePermissions,
        filesystem::FilesystemPermissions,
    },
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc,
        },
    },
};

/// The Talos installer, a system container the system containerd starts in
/// installer_t from its image under /system/var.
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
            files: vec![
                // Its own image, where it also keeps its temporary files and
                // the mount points of /boot and the ESP.
                FileAccess::manage(D::Installer, D::SystemVar),
                FileAccess::manage_links(D::Installer, D::SystemVar),
                FileAccess::allow(D::Installer, D::SystemVar, [DirPermissions::MountOn]),
                // /boot, an xattr filesystem that is never labelled, with the
                // ESP mounted on a directory in it.
                FileAccess::manage(D::Installer, D::Unlabeled),
                FileAccess::allow(D::Installer, D::Unlabeled, [DirPermissions::MountOn]),
                // The ESP, which is vfat.
                FileAccess::manage(D::Installer, D::ForeignFs),
                // Set the UEFI boot entries. The variables are immutable
                // until an ioctl clears the flag.
                FileAccess::manage(D::Installer, D::Efivarfs),
                FileAccess::allow(D::Installer, D::Efivarfs, [FilePermissions::Ioctl]),
                // Repair the ESP range of an MD boot array on upgrade,
                // through /sys/block/mdN/md/sync_*.
                FileAccess::allow(
                    D::Installer,
                    D::Sysfs,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                // Find the disk in /dev, by its links too.
                FileAccess::read(D::Installer, D::Device),
            ],
            devices: vec![
                // Partition the disk, format the partitions and write to
                // them.
                DeviceAccess::allow(
                    D::Installer,
                    D::Device,
                    [
                        BlkFilePermissions::GetAttr,
                        BlkFilePermissions::Ioctl,
                        BlkFilePermissions::Lock,
                        BlkFilePermissions::Open,
                        BlkFilePermissions::Read,
                        BlkFilePermissions::Write,
                    ],
                ),
                DeviceAccess::read_write_chr(D::Installer, D::Device),
            ],
            filesystem: vec![
                // Mount and unmount /boot and the ESP.
                FilesystemAccess::allow(
                    D::Installer,
                    D::Fs,
                    [FilesystemPermissions::Mount, FilesystemPermissions::Unmount],
                ),
                FilesystemAccess::allow(
                    D::Installer,
                    D::ForeignFs,
                    [FilesystemPermissions::Mount, FilesystemPermissions::Unmount],
                ),
                // What it creates on /boot, on the ESP and in efivarfs has
                // the type of the filesystem's existing files.
                FilesystemAccess::associate(D::Unlabeled, D::Fs),
                FilesystemAccess::associate(D::ForeignFs, Target::SelfDomain),
                FilesystemAccess::associate(D::Efivarfs, Target::SelfDomain),
            ],
            ipc: vec![
                // Talk to machined over its API socket.
                Ipc::connect_stream(D::Installer, D::Init, D::MachineSocket),
            ],
            ..Default::default()
        }
    }
}
