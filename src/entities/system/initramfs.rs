// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The initramfs init, before it switches root.
//!
//! initramfs_t outlives the initramfs: when the rootfs is mounted with
//! overlayfs, initramfs_t is the mounter, and overlayfs checks it on every
//! access through the mount (most often `execute`), on top of the caller.

use crate::{
    cil::Target,
    classes::permissions::{
        blk_file::BlkFilePermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
        filesystem::FilesystemPermissions, process::ProcessPermissions,
        process2::Process2Permissions,
    },
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, processes::ProcessAccess,
        },
    },
};

/// The initramfs init, which loads the policy and then executes machined.
pub(super) struct Initramfs;

impl Entity for Initramfs {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Execute machined (/usr/bin/init) once the policy is loaded,
                // which moves PID 1 from initramfs_t into init_t.
                Exec::auto(D::Initramfs, D::InitExec, D::Init),
            ],
            processes: vec![
                // Its own processes.
                ProcessAccess::allow(
                    D::Initramfs,
                    Target::SelfDomain,
                    ProcessPermissions::all_but_ptrace(),
                ),
                // machined, which it becomes.
                ProcessAccess::allow(D::Initramfs, D::Init, ProcessPermissions::all_but_ptrace()),
                // init_exec_t is on the NOSUID rootfs squashfs.
                ProcessAccess::allow(
                    D::Initramfs,
                    D::Init,
                    [Process2Permissions::NoSuidTransition],
                ),
                // machined keeps the descriptors the initramfs init opened,
                // such as the console.
                ProcessAccess::use_fds(D::Init, D::Initramfs),
                // So does the kernel, for the descriptors handed to it.
                ProcessAccess::use_fds(D::Kernel, D::Initramfs),
            ],
            files: vec![
                // Find init: walk the rootfs and /usr/bin, and read init
                // itself (`fs_classes (ro)`, subset: dir, file, lnk_file).
                FileAccess::read(D::Initramfs, D::Rootfs),
                FileAccess::read(D::Initramfs, D::BinExec),
                FileAccess::read(D::Initramfs, D::InitExec),
                // /dev, the devtmpfs (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(D::Initramfs, D::Device),
                // Move /dev into the new root, and mount on it.
                FileAccess::allow(D::Initramfs, D::Device, [DirPermissions::MountOn]),
            ],
            devices: vec![
                // The device nodes in /dev, the console among them
                // (`fs_classes (rw)`, subset: chr_file, blk_file).
                DeviceAccess::read_write_chr(D::Initramfs, D::Device),
                DeviceAccess::allow(
                    D::Initramfs,
                    D::Device,
                    [
                        ChrFilePermissions::Create,
                        ChrFilePermissions::Unlink,
                        ChrFilePermissions::SetAttr,
                    ],
                ),
                DeviceAccess::allow(
                    D::Initramfs,
                    D::Device,
                    [
                        BlkFilePermissions::GetAttr,
                        BlkFilePermissions::Open,
                        BlkFilePermissions::Read,
                        BlkFilePermissions::Write,
                        BlkFilePermissions::Ioctl,
                        BlkFilePermissions::Create,
                        BlkFilePermissions::Unlink,
                        BlkFilePermissions::SetAttr,
                    ],
                ),
            ],
            filesystem: vec![
                // The devtmpfs itself (`fs_classes (rw)`, subset:
                // filesystem).
                FilesystemAccess::mount(D::Initramfs, D::Device),
                FilesystemAccess::allow(
                    D::Initramfs,
                    D::Device,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::Associate,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
