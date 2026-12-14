// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Filesystems, and how the files on each one are labelled.

use std::{collections::BTreeMap, fmt::Display};

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain,
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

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
    fs_use: Option<(FsUse, Domain)>,
    /// The type of the files under each path, relative to the filesystem's
    /// root. The longest matching path wins.
    paths: BTreeMap<&'static str, Domain>,
}

impl FilesystemDefinition {
    /// `filesystem` labelled by `behaviour`, the filesystem itself being of
    /// type `domain`.
    fn fs_use(filesystem: Filesystem, behaviour: FsUse, domain: Domain) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: Some((behaviour, domain)),
            paths: BTreeMap::new(),
        }
    }

    /// `filesystem` with every file on it of type `domain`.
    fn genfs(filesystem: Filesystem, domain: Domain) -> Self {
        FilesystemDefinition {
            filesystem,
            fs_use: None,
            paths: BTreeMap::from([("/", domain)]),
        }
    }

    /// Also labels the files under `path` with the type of `domain`.
    fn path(mut self, path: &'static str, domain: Domain) -> Self {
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
    fn definition(self) -> FilesystemDefinition {
        match self {
            Filesystem::Devpts => FilesystemDefinition::fs_use(self, FsUse::Trans, Domain::Devpts),
            Filesystem::Tmpfs | Filesystem::Shm | Filesystem::Mqueue => {
                FilesystemDefinition::fs_use(self, FsUse::Trans, Domain::Tmpfs)
            }
            Filesystem::Ramfs => FilesystemDefinition::fs_use(self, FsUse::Trans, Domain::Ramfs),
            Filesystem::Hugetlbfs => {
                FilesystemDefinition::fs_use(self, FsUse::Trans, Domain::Hugetlbfs)
            }
            Filesystem::Devtmpfs => {
                FilesystemDefinition::fs_use(self, FsUse::Trans, Domain::Device)
            }

            Filesystem::Rootfs => FilesystemDefinition::genfs(self, Domain::Rootfs),
            Filesystem::Sysfs => {
                FilesystemDefinition::genfs(self, Domain::Sysfs).path("/module", Domain::SysModule)
            }
            Filesystem::Bpf => FilesystemDefinition::genfs(self, Domain::Bpf),
            Filesystem::Debugfs => FilesystemDefinition::genfs(self, Domain::Debugfs),
            Filesystem::Cgroup | Filesystem::Cgroup2 => {
                FilesystemDefinition::genfs(self, Domain::Cgroup)
            }
            Filesystem::Selinuxfs => FilesystemDefinition::genfs(self, Domain::Selinuxfs),
            Filesystem::Proc => FilesystemDefinition::genfs(self, Domain::Procfs)
                .path("/cmdline", Domain::ProcCmdline)
                .path("/sys", Domain::ProcSysctl)
                // These start with /sys, yet are not sysctls.
                .path("/sysrq-trigger", Domain::Procfs)
                .path("/sysvipc", Domain::Procfs),
            Filesystem::Securityfs => FilesystemDefinition::genfs(self, Domain::Securityfs),
            Filesystem::Tracefs => FilesystemDefinition::genfs(self, Domain::Tracefs),
            Filesystem::Efivarfs => FilesystemDefinition::genfs(self, Domain::Efivarfs),
            Filesystem::AnonInodefs => FilesystemDefinition::genfs(self, Domain::AnonInodefs),
            Filesystem::BinfmtMisc => FilesystemDefinition::genfs(self, Domain::BinfmtMisc),
            Filesystem::Bdev => FilesystemDefinition::genfs(self, Domain::Bdev),
            Filesystem::Autofs | Filesystem::Automount => {
                FilesystemDefinition::genfs(self, Domain::Autofs)
            }
            Filesystem::Fuse | Filesystem::Fuseblk | Filesystem::Fusectl => {
                FilesystemDefinition::genfs(self, Domain::FuseFs)
            }
            Filesystem::Configfs => FilesystemDefinition::genfs(self, Domain::Configfs),
            Filesystem::Futexfs => FilesystemDefinition::genfs(self, Domain::Futexfs),
            Filesystem::Infinibandeventfs => {
                FilesystemDefinition::genfs(self, Domain::Infinibandeventfs)
            }
            Filesystem::Inotifyfs => FilesystemDefinition::genfs(self, Domain::Inotifyfs),
            Filesystem::Nfsd => FilesystemDefinition::genfs(self, Domain::Nfsd),
            Filesystem::Nsfs => FilesystemDefinition::genfs(self, Domain::Nsfs),
            Filesystem::Pstore => FilesystemDefinition::genfs(self, Domain::Pstore),
            Filesystem::RpcPipefs => FilesystemDefinition::genfs(self, Domain::RpcPipefs),
            Filesystem::Functionfs
            | Filesystem::Gadgetfs
            | Filesystem::Usbdevfs
            | Filesystem::Usbfs => FilesystemDefinition::genfs(self, Domain::Usbfs),

            Filesystem::Fat
            | Filesystem::Hfs
            | Filesystem::Hfsplus
            | Filesystem::Msdos
            | Filesystem::Ntfs
            | Filesystem::Ntfs3g
            | Filesystem::Vfat => FilesystemDefinition::genfs(self, Domain::ForeignFs),
            Filesystem::Iso9660 | Filesystem::Udf => {
                FilesystemDefinition::genfs(self, Domain::IsoFs)
            }
            Filesystem::Sysv | Filesystem::V7 => FilesystemDefinition::genfs(self, Domain::SysvFs),

            Filesystem::Afs
            | Filesystem::Cifs
            | Filesystem::Coda
            | Filesystem::Dazukofs
            | Filesystem::Ncpfs
            | Filesystem::Nfs
            | Filesystem::Nfs4
            | Filesystem::Panfs
            | Filesystem::Smbfs => FilesystemDefinition::genfs(self, Domain::NetworkFs),
            // Talos declares both an `fsuse` and a `genfscon` for lustre and
            // virtiofs. The `fsuse` is the one the kernel goes by.
            Filesystem::Lustre => FilesystemDefinition::fs_use(self, FsUse::Xattr, Domain::Fs)
                .path("/", Domain::NetworkFs),

            Filesystem::Vboxsf | Filesystem::Vmblock | Filesystem::Vmhgfs | Filesystem::Xenfs => {
                FilesystemDefinition::genfs(self, Domain::VmblockFs)
            }
            Filesystem::Virtiofs => FilesystemDefinition::fs_use(self, FsUse::Xattr, Domain::Fs)
                .path("/", Domain::VmblockFs),

            Filesystem::Sockfs | Filesystem::Pipefs | Filesystem::Eventpollfs => {
                FilesystemDefinition::fs_use(self, FsUse::Task, Domain::Fs)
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
            | Filesystem::Btrfs => FilesystemDefinition::fs_use(self, FsUse::Xattr, Domain::Fs),
        }
    }
}
