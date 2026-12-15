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
    Devpts,
    Tmpfs,
    Shm,
    Mqueue,
    Ramfs,
    Hugetlbfs,
    Devtmpfs,

    // Pseudo-filesystems labelled by path.
    Rootfs,
    Sysfs,
    Bpf,
    Debugfs,
    Cgroup,
    Cgroup2,
    Selinuxfs,
    Proc,
    Securityfs,
    Tracefs,
    Efivarfs,
    AnonInodefs,
    BinfmtMisc,
    Bdev,
    Autofs,
    Automount,
    Fuse,
    Fuseblk,
    Fusectl,
    Configfs,
    Futexfs,
    Infinibandeventfs,
    Inotifyfs,
    Nfsd,
    Nsfs,
    Pstore,
    RpcPipefs,
    Functionfs,
    Gadgetfs,
    Usbdevfs,
    Usbfs,

    // Foreign filesystems, which cannot store labels.
    Fat,
    Hfs,
    Hfsplus,
    Msdos,
    Ntfs,
    Ntfs3g,
    Vfat,
    Iso9660,
    Udf,
    Sysv,
    V7,

    // Network filesystems.
    Afs,
    Cifs,
    Coda,
    Dazukofs,
    Lustre,
    Ncpfs,
    Nfs,
    Nfs4,
    Panfs,
    Smbfs,

    // Filesystems shared with a hypervisor.
    Vboxsf,
    Virtiofs,
    Vmblock,
    Vmhgfs,
    Xenfs,

    // Kernel-internal filesystems whose objects take their creator's label.
    Sockfs,
    Pipefs,
    Eventpollfs,

    // Filesystems that store labels in extended attributes.
    Zfs,
    Xfs,
    Ubifs,
    Squashfs,
    Overlay,
    Jfs,
    Jffs2,
    Gpfs,
    Gfs2,
    Gfs,
    F2fs,
    Ext4dev,
    Ext4,
    Ext3,
    Ext2,
    Erofs,
    Encfs,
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
    /// root. The longest matching path wins.
    paths: BTreeMap<&'static str, D>,
}

impl FilesystemDefinition {
    /// `filesystem` labelled by `behaviour`, the filesystem itself being of
    /// type `domain`.
    fn fs_use(filesystem: Filesystem, behaviour: FsUse, domain: D) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: Some((behaviour, domain)),
            paths: BTreeMap::new(),
        }
    }

    /// `filesystem` with every file on it of type `domain`.
    fn genfs(filesystem: Filesystem, domain: D) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: None,
            paths: BTreeMap::from([("/", domain)]),
        }
    }

    /// Also labels the files under `path` with the type of `domain`.
    fn path(mut self, path: &'static str, domain: D) -> Self {
        self.paths.insert(path, domain);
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
            self.paths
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
