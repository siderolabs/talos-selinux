// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Filesystems, and how the files on each one are labelled.

use std::{collections::BTreeMap, fmt::Display};

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain as D,
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

use self::FilesystemDefinition as Def;

/// A filesystem type, as the kernel names it.
///
/// How each one is labelled is declared in [`Filesystem::definition`]. The
/// `Display` impl yields the filesystem name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, EnumIter)]
pub(crate) enum Filesystem {
    // Pseudo-filesystems whose files take a label from their creator.
    /// Pseudo-terminal devices, at /dev/pts.
    Devpts,
    /// Memory-backed files, e.g. /run, /tmp and /dev/shm.
    Tmpfs,
    /// Shared memory, under the shmem filesystem's old name.
    Shm,
    /// POSIX message queues, at /dev/mqueue.
    Mqueue,
    /// Memory-backed files, without tmpfs's size limit or swap.
    Ramfs,
    /// Files backed by huge pages, e.g. /dev/hugepages.
    Hugetlbfs,
    /// Device nodes the kernel creates, at /dev.
    Devtmpfs,

    // Pseudo-filesystems labelled by path.
    /// The kernel's initial root, which the initramfs is unpacked into.
    Rootfs,
    /// Devices, drivers and other kernel objects, at /sys.
    Sysfs,
    /// Pinned BPF programs and maps, at /sys/fs/bpf.
    Bpf,
    /// Kernel debugging interfaces, at /sys/kernel/debug.
    Debugfs,
    /// cgroup v1 hierarchies.
    Cgroup,
    /// The unified cgroup v2 hierarchy, at /sys/fs/cgroup.
    Cgroup2,
    /// The SELinux interface, at /sys/fs/selinux.
    Selinuxfs,
    /// Processes and kernel state, at /proc.
    Proc,
    /// LSM interfaces such as IMA's, at /sys/kernel/security.
    Securityfs,
    /// The ftrace tracing interface, at /sys/kernel/tracing.
    Tracefs,
    /// UEFI variables, at /sys/firmware/efi/efivars.
    Efivarfs,
    /// Kernel-internal: anonymous inodes, behind eventfd, timerfd, signalfd
    /// and the like.
    AnonInodefs,
    /// Extra executable formats, at /proc/sys/fs/binfmt_misc.
    BinfmtMisc,
    /// Kernel-internal: block device inodes.
    Bdev,
    /// Automounter trigger points.
    Autofs,
    /// autofs, under an older name.
    Automount,
    /// Filesystems served by a userspace process (FUSE).
    Fuse,
    /// FUSE filesystems backed by a block device.
    Fuseblk,
    /// FUSE connection control, at /sys/fs/fuse/connections.
    Fusectl,
    /// Kernel objects created from userspace, e.g. USB gadgets, at
    /// /sys/kernel/config.
    Configfs,
    /// Kernel-internal: futex file descriptors, on older kernels.
    Futexfs,
    /// InfiniBand event files, on older kernels.
    Infinibandeventfs,
    /// Kernel-internal: inotify instances, on older kernels.
    Inotifyfs,
    /// The NFS server's control interface, at /proc/fs/nfsd.
    Nfsd,
    /// Kernel-internal: namespace handles, as in /proc/<pid>/ns.
    Nsfs,
    /// Kernel logs kept across crashes, at /sys/fs/pstore.
    Pstore,
    /// Sun RPC upcalls to userspace daemons such as rpc.gssd and rpc.idmapd.
    RpcPipefs,
    /// USB gadget functions implemented in userspace.
    Functionfs,
    /// USB gadget drivers in userspace, the older interface.
    Gadgetfs,
    /// usbfs, under an older name.
    Usbdevfs,
    /// USB devices exposed to userspace, at /proc/bus/usb on older kernels.
    Usbfs,

    // Foreign filesystems, which cannot store labels.
    /// FAT, under its generic name.
    Fat,
    /// Apple HFS.
    Hfs,
    /// Apple HFS+.
    Hfsplus,
    /// FAT with 8.3 file names only.
    Msdos,
    /// Windows NTFS, through a kernel driver.
    Ntfs,
    /// Windows NTFS, through the ntfs-3g FUSE driver.
    Ntfs3g,
    /// FAT with long file names, e.g. the EFI system partition.
    Vfat,
    /// CD-ROM images.
    Iso9660,
    /// DVD and Blu-ray images (UDF).
    Udf,
    /// System V Unix filesystems.
    Sysv,
    /// Unix Version 7 filesystems.
    V7,

    // Network filesystems.
    /// The Andrew File System.
    Afs,
    /// SMB shares, through the CIFS client.
    Cifs,
    /// The Coda distributed filesystem.
    Coda,
    /// DazukoFS, a stacked filesystem for on-access scanning.
    Dazukofs,
    /// The Lustre cluster filesystem.
    Lustre,
    /// Novell NetWare shares.
    Ncpfs,
    /// NFS v2 and v3 mounts.
    Nfs,
    /// NFS v4 mounts.
    Nfs4,
    /// The Panasas PanFS cluster filesystem.
    Panfs,
    /// SMB shares, through the old smbfs client.
    Smbfs,

    // Filesystems shared with a hypervisor.
    /// VirtualBox shared folders.
    Vboxsf,
    /// Host directories shared over virtio-fs.
    Virtiofs,
    /// VMware drag-and-drop staging.
    Vmblock,
    /// VMware shared folders.
    Vmhgfs,
    /// The Xen control interface, at /proc/xen.
    Xenfs,

    // Kernel-internal filesystems whose objects take their creator's label.
    /// Kernel-internal: sockets.
    Sockfs,
    /// Kernel-internal: pipes.
    Pipefs,
    /// Kernel-internal: epoll instances, on older kernels.
    Eventpollfs,

    // Filesystems that store labels in extended attributes.
    /// OpenZFS.
    Zfs,
    /// XFS, which Talos formats its STATE and EPHEMERAL partitions with.
    Xfs,
    /// UBIFS, on raw flash.
    Ubifs,
    /// Compressed read-only images, e.g. the Talos root filesystem and
    /// system extensions.
    Squashfs,
    /// Directories stacked into one, e.g. container root filesystems.
    Overlay,
    /// IBM JFS.
    Jfs,
    /// JFFS2, on raw flash.
    Jffs2,
    /// IBM Spectrum Scale (GPFS).
    Gpfs,
    /// The GFS2 cluster filesystem.
    Gfs2,
    /// GFS, GFS2's predecessor.
    Gfs,
    /// F2FS, built for flash storage.
    F2fs,
    /// ext4, under its development name.
    Ext4dev,
    /// ext4.
    Ext4,
    /// ext3.
    Ext3,
    /// ext2.
    Ext2,
    /// EROFS, compressed and read-only.
    Erofs,
    /// EncFS encrypted directories.
    Encfs,
    /// Btrfs.
    Btrfs,
}

impl Display for Filesystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Filesystem::Devpts => write!(f, "devpts"),
            Filesystem::Tmpfs => write!(f, "tmpfs"),
            Filesystem::Shm => write!(f, "shm"),
            Filesystem::Mqueue => write!(f, "mqueue"),
            Filesystem::Ramfs => write!(f, "ramfs"),
            Filesystem::Hugetlbfs => write!(f, "hugetlbfs"),
            Filesystem::Devtmpfs => write!(f, "devtmpfs"),
            Filesystem::Rootfs => write!(f, "rootfs"),
            Filesystem::Sysfs => write!(f, "sysfs"),
            Filesystem::Bpf => write!(f, "bpf"),
            Filesystem::Debugfs => write!(f, "debugfs"),
            Filesystem::Cgroup => write!(f, "cgroup"),
            Filesystem::Cgroup2 => write!(f, "cgroup2"),
            Filesystem::Selinuxfs => write!(f, "selinuxfs"),
            Filesystem::Proc => write!(f, "proc"),
            Filesystem::Securityfs => write!(f, "securityfs"),
            Filesystem::Tracefs => write!(f, "tracefs"),
            Filesystem::Efivarfs => write!(f, "efivarfs"),
            Filesystem::AnonInodefs => write!(f, "anon_inodefs"),
            Filesystem::BinfmtMisc => write!(f, "binfmt_misc"),
            Filesystem::Bdev => write!(f, "bdev"),
            Filesystem::Autofs => write!(f, "autofs"),
            Filesystem::Automount => write!(f, "automount"),
            Filesystem::Fuse => write!(f, "fuse"),
            Filesystem::Fuseblk => write!(f, "fuseblk"),
            Filesystem::Fusectl => write!(f, "fusectl"),
            Filesystem::Configfs => write!(f, "configfs"),
            Filesystem::Futexfs => write!(f, "futexfs"),
            Filesystem::Infinibandeventfs => write!(f, "infinibandeventfs"),
            Filesystem::Inotifyfs => write!(f, "inotifyfs"),
            Filesystem::Nfsd => write!(f, "nfsd"),
            Filesystem::Nsfs => write!(f, "nsfs"),
            Filesystem::Pstore => write!(f, "pstore"),
            Filesystem::RpcPipefs => write!(f, "rpc_pipefs"),
            Filesystem::Functionfs => write!(f, "functionfs"),
            Filesystem::Gadgetfs => write!(f, "gadgetfs"),
            Filesystem::Usbdevfs => write!(f, "usbdevfs"),
            Filesystem::Usbfs => write!(f, "usbfs"),
            Filesystem::Fat => write!(f, "fat"),
            Filesystem::Hfs => write!(f, "hfs"),
            Filesystem::Hfsplus => write!(f, "hfsplus"),
            Filesystem::Msdos => write!(f, "msdos"),
            Filesystem::Ntfs => write!(f, "ntfs"),
            Filesystem::Ntfs3g => write!(f, "ntfs-3g"),
            Filesystem::Vfat => write!(f, "vfat"),
            Filesystem::Iso9660 => write!(f, "iso9660"),
            Filesystem::Udf => write!(f, "udf"),
            Filesystem::Sysv => write!(f, "sysv"),
            Filesystem::V7 => write!(f, "v7"),
            Filesystem::Afs => write!(f, "afs"),
            Filesystem::Cifs => write!(f, "cifs"),
            Filesystem::Coda => write!(f, "coda"),
            Filesystem::Dazukofs => write!(f, "dazukofs"),
            Filesystem::Lustre => write!(f, "lustre"),
            Filesystem::Ncpfs => write!(f, "ncpfs"),
            Filesystem::Nfs => write!(f, "nfs"),
            Filesystem::Nfs4 => write!(f, "nfs4"),
            Filesystem::Panfs => write!(f, "panfs"),
            Filesystem::Smbfs => write!(f, "smbfs"),
            Filesystem::Vboxsf => write!(f, "vboxsf"),
            Filesystem::Virtiofs => write!(f, "virtiofs"),
            Filesystem::Vmblock => write!(f, "vmblock"),
            Filesystem::Vmhgfs => write!(f, "vmhgfs"),
            Filesystem::Xenfs => write!(f, "xenfs"),
            Filesystem::Sockfs => write!(f, "sockfs"),
            Filesystem::Pipefs => write!(f, "pipefs"),
            Filesystem::Eventpollfs => write!(f, "eventpollfs"),
            Filesystem::Zfs => write!(f, "zfs"),
            Filesystem::Xfs => write!(f, "xfs"),
            Filesystem::Ubifs => write!(f, "ubifs"),
            Filesystem::Squashfs => write!(f, "squashfs"),
            Filesystem::Overlay => write!(f, "overlay"),
            Filesystem::Jfs => write!(f, "jfs"),
            Filesystem::Jffs2 => write!(f, "jffs2"),
            Filesystem::Gpfs => write!(f, "gpfs"),
            Filesystem::Gfs2 => write!(f, "gfs2"),
            Filesystem::Gfs => write!(f, "gfs"),
            Filesystem::F2fs => write!(f, "f2fs"),
            Filesystem::Ext4dev => write!(f, "ext4dev"),
            Filesystem::Ext4 => write!(f, "ext4"),
            Filesystem::Ext3 => write!(f, "ext3"),
            Filesystem::Ext2 => write!(f, "ext2"),
            Filesystem::Erofs => write!(f, "erofs"),
            Filesystem::Encfs => write!(f, "encfs"),
            Filesystem::Btrfs => write!(f, "btrfs"),
        }
    }
}

/// Where a filesystem's files get their label from, for an `fsuse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FsUse {
    /// The `security.selinux` extended attribute stored with each file.
    Xattr,
    /// The process that creates the object: used for pipes and sockets.
    Task,
    /// A type transition from the creating process and the filesystem's label.
    Trans,
}

impl Display for FsUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsUse::Xattr => write!(f, "xattr"),
            FsUse::Task => write!(f, "task"),
            FsUse::Trans => write!(f, "trans"),
        }
    }
}

/// How the files on a filesystem are labelled.
///
/// A filesystem either has a labelling behaviour of its own (`fsuse`), or is
/// labelled by path (`genfscon`). The kernel looks for an `fsuse` first, and
/// only falls back to the paths when there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesystemDefinition {
    filesystem: Filesystem,
    /// The labelling behaviour, and the type of the filesystem itself.
    fs_use: Option<(FsUse, D)>,
    /// The type of the files under each path, relative to the filesystem's
    /// root. The longest matching path wins. This will create corresponding
    ///`genfscon` statements for the given filesystem in compiled CIL.
    genfscon_paths: BTreeMap<&'static str, D>,
}

impl FilesystemDefinition {
    /// `filesystem` labelled by `behaviour`, the filesystem itself being of
    /// type `domain`.
    fn fs_use(filesystem: Filesystem, behaviour: FsUse, domain: D) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: Some((behaviour, domain)),
            genfscon_paths: BTreeMap::new(),
        }
    }

    /// `filesystem` with every file on it of type `domain`.
    fn genfs(filesystem: Filesystem, domain: D) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: None,
            genfscon_paths: BTreeMap::from([("/", domain)]),
        }
    }

    /// Also labels the files under `path` with the type of `domain`.
    fn path(mut self, path: &'static str, domain: D) -> Self {
        self.genfscon_paths.insert(path, domain);
        self
    }
}

impl CompileCILRules for FilesystemDefinition {
    /// The statements that label this filesystem and the files on it.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = Vec::new();

        rules.extend(
            self.fs_use
                .iter()
                .map(|&(behaviour, domain)| CILStatement::FsUse {
                    behaviour,
                    filesystem: self.filesystem,
                    user: User::System,
                    role: Role::Object,
                    domain,
                    range: LevelRange::single(Level::SystemLow),
                }),
        );
        rules.extend(
            self.genfscon_paths
                .iter()
                .map(|(&path, &domain)| CILStatement::GenFsCon {
                    filesystem: self.filesystem,
                    path,
                    user: User::System,
                    role: Role::Object,
                    domain,
                    range: LevelRange::single(Level::SystemLow),
                }),
        );

        rules
    }
}

impl PolicyObject for Filesystem {
    type Definition = FilesystemDefinition;

    /// How this filesystem is labelled.
    fn definition(self) -> Def {
        match self {
            Filesystem::Devpts => Def::fs_use(self, FsUse::Trans, D::Devpts),
            Filesystem::Tmpfs | Filesystem::Shm | Filesystem::Mqueue => {
                Def::fs_use(self, FsUse::Trans, D::Tmpfs)
            }
            Filesystem::Ramfs => Def::fs_use(self, FsUse::Trans, D::Ramfs),
            Filesystem::Hugetlbfs => Def::fs_use(self, FsUse::Trans, D::Hugetlbfs),
            Filesystem::Devtmpfs => Def::fs_use(self, FsUse::Trans, D::Device),

            Filesystem::Rootfs => Def::genfs(self, D::Rootfs),
            Filesystem::Sysfs => Def::genfs(self, D::Sysfs).path("/module", D::SysModule),
            Filesystem::Bpf => Def::genfs(self, D::Bpf),
            Filesystem::Debugfs => Def::genfs(self, D::Debugfs),
            Filesystem::Cgroup | Filesystem::Cgroup2 => Def::genfs(self, D::Cgroup),
            Filesystem::Selinuxfs => Def::genfs(self, D::Selinuxfs),
            Filesystem::Proc => Def::genfs(self, D::Procfs)
                .path("/cmdline", D::ProcCmdline)
                .path("/sys", D::ProcSysctl)
                // These start with /sys, yet are not sysctls.
                .path("/sysrq-trigger", D::Procfs)
                .path("/sysvipc", D::Procfs),
            Filesystem::Securityfs => Def::genfs(self, D::Securityfs),
            Filesystem::Tracefs => Def::genfs(self, D::Tracefs),
            Filesystem::Efivarfs => Def::genfs(self, D::Efivarfs),
            Filesystem::AnonInodefs => Def::genfs(self, D::AnonInodefs),
            Filesystem::BinfmtMisc => Def::genfs(self, D::BinfmtMisc),
            Filesystem::Bdev => Def::genfs(self, D::Bdev),
            Filesystem::Autofs | Filesystem::Automount => Def::genfs(self, D::Autofs),
            Filesystem::Fuse | Filesystem::Fuseblk | Filesystem::Fusectl => {
                Def::genfs(self, D::FuseFs)
            }
            Filesystem::Configfs => Def::genfs(self, D::Configfs),
            Filesystem::Futexfs => Def::genfs(self, D::Futexfs),
            Filesystem::Infinibandeventfs => Def::genfs(self, D::Infinibandeventfs),
            Filesystem::Inotifyfs => Def::genfs(self, D::Inotifyfs),
            Filesystem::Nfsd => Def::genfs(self, D::Nfsd),
            Filesystem::Nsfs => Def::genfs(self, D::Nsfs),
            Filesystem::Pstore => Def::genfs(self, D::Pstore),
            Filesystem::RpcPipefs => Def::genfs(self, D::RpcPipefs),
            Filesystem::Functionfs
            | Filesystem::Gadgetfs
            | Filesystem::Usbdevfs
            | Filesystem::Usbfs => Def::genfs(self, D::Usbfs),

            Filesystem::Fat
            | Filesystem::Hfs
            | Filesystem::Hfsplus
            | Filesystem::Msdos
            | Filesystem::Ntfs
            | Filesystem::Ntfs3g
            | Filesystem::Vfat => Def::genfs(self, D::ForeignFs),
            Filesystem::Iso9660 | Filesystem::Udf => Def::genfs(self, D::IsoFs),
            Filesystem::Sysv | Filesystem::V7 => Def::genfs(self, D::SysvFs),

            Filesystem::Afs
            | Filesystem::Cifs
            | Filesystem::Coda
            | Filesystem::Dazukofs
            | Filesystem::Ncpfs
            | Filesystem::Nfs
            | Filesystem::Nfs4
            | Filesystem::Panfs
            | Filesystem::Smbfs => Def::genfs(self, D::NetworkFs),
            // Talos declares both an `fsuse` and a `genfscon` for lustre and
            // virtiofs. The `fsuse` is the one the kernel goes by.
            Filesystem::Lustre => Def::fs_use(self, FsUse::Xattr, D::Fs).path("/", D::NetworkFs),

            Filesystem::Vboxsf | Filesystem::Vmblock | Filesystem::Vmhgfs | Filesystem::Xenfs => {
                Def::genfs(self, D::VmblockFs)
            }
            Filesystem::Virtiofs => Def::fs_use(self, FsUse::Xattr, D::Fs).path("/", D::VmblockFs),

            Filesystem::Sockfs | Filesystem::Pipefs | Filesystem::Eventpollfs => {
                Def::fs_use(self, FsUse::Task, D::Fs)
            }

            Filesystem::Zfs
            | Filesystem::Xfs
            | Filesystem::Ubifs
            | Filesystem::Squashfs
            | Filesystem::Overlay
            | Filesystem::Jfs
            | Filesystem::Jffs2
            | Filesystem::Gpfs
            | Filesystem::Gfs2
            | Filesystem::Gfs
            | Filesystem::F2fs
            | Filesystem::Ext4dev
            | Filesystem::Ext4
            | Filesystem::Ext3
            | Filesystem::Ext2
            | Filesystem::Erofs
            | Filesystem::Encfs
            | Filesystem::Btrfs => Def::fs_use(self, FsUse::Xattr, D::Fs),
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every filesystem's definition builds without panicking.
    #[test]
    fn every_filesystem_builds() {
        for filesystem in Filesystem::iter() {
            filesystem.definition();
        }
    }

    /// Every filesystem's definition compiles to CIL without panicking.
    #[test]
    fn every_filesystem_compiles() {
        for filesystem in Filesystem::iter() {
            filesystem.definition().rules();
        }
    }
}
