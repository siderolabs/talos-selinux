//! Composite permissions: named sets of permissions spanning several classes,
//! like CIL classmaps.

use std::collections::{HashMap, HashSet};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    classes::{
        ObjectClass, PermissionSet, blk_file::BlkFilePermissions, chr_file::ChrFilePermissions,
        dir::DirPermissions, fifo_file::FifoFilePermissions, file::FilePermissions,
        filesystem::FilesystemPermissions, lnk_file::LnkFilePermissions,
        process::ProcessPermissions, sock_file::SockFilePermissions,
    },
    object::PolicyObject,
};

/// A named set of permissions spanning several classes, like a CIL classmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CompositePermission {
    /// Read the attributes of filesystem objects (`fs_classes (getattr)`).
    FsGetAttr,
    /// Issue `ioctl(2)` requests on filesystem objects (`fs_classes (ioctl)`).
    FsIoctl,
    /// Relabel filesystems and filesystem objects away from a type
    /// (`fs_classes (relabelfrom)`).
    FsRelabelFrom,
    /// Relabel filesystems and filesystem objects to a type
    /// (`fs_classes (relabelto)`).
    FsRelabelTo,
    /// Mount a filesystem on top of filesystem objects (`fs_classes (mounton)`).
    FsMountOn,
    /// Every process permission but `ptrace` (`process_classes (full)`).
    ProcessFull,
    /// Send, receive and inherit signals (`process_classes (signal)`).
    ProcessSignal,
}

/// The permissions a composite permission grants, by class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositePermissionDefinition {
    composite: CompositePermission,
    /// Permission names, as they appear in CIL, in the order each class defines
    /// them.
    permissions: HashMap<ObjectClass, Vec<String>>,
}

impl CompositePermissionDefinition {
    /// A definition for `composite` that grants nothing yet.
    fn new(composite: CompositePermission) -> CompositePermissionDefinition {
        CompositePermissionDefinition {
            composite,
            permissions: HashMap::new(),
        }
    }

    /// Adds `permissions` to this composite, under their own class.
    ///
    /// # Panics
    ///
    /// When `permissions` is empty, or when this composite already grants
    /// permissions of their class: each class is granted once.
    fn grant<P: PermissionSet>(
        mut self,
        permissions: impl IntoIterator<Item = P>,
    ) -> CompositePermissionDefinition {
        let permissions: HashSet<P> = permissions.into_iter().collect();
        assert!(
            !permissions.is_empty(),
            "{:?} grants no {} permissions",
            self.composite,
            P::CLASS
        );

        let previous = self.permissions.insert(
            P::CLASS,
            P::iter()
                .filter(|p| permissions.contains(p))
                .map(|p| p.to_string())
                .collect(),
        );
        assert!(
            previous.is_none(),
            "{:?} grants {} permissions twice",
            self.composite,
            P::CLASS
        );

        self
    }

    /// The permissions this composite grants, by class.
    pub(crate) fn permissions(&self) -> &HashMap<ObjectClass, Vec<String>> {
        &self.permissions
    }
}

impl PolicyObject for CompositePermission {
    type Definition = CompositePermissionDefinition;

    /// The permissions this composite grants, by class.
    fn definition(self) -> CompositePermissionDefinition {
        match self {
            CompositePermission::FsGetAttr => CompositePermissionDefinition::new(self)
                .grant([FilePermissions::GetAttr])
                .grant([DirPermissions::GetAttr])
                .grant([LnkFilePermissions::GetAttr])
                .grant([ChrFilePermissions::GetAttr])
                .grant([BlkFilePermissions::GetAttr])
                .grant([SockFilePermissions::GetAttr])
                .grant([FifoFilePermissions::GetAttr]),
            CompositePermission::FsIoctl => CompositePermissionDefinition::new(self)
                .grant([FilePermissions::Ioctl])
                .grant([DirPermissions::Ioctl])
                .grant([LnkFilePermissions::Ioctl])
                .grant([ChrFilePermissions::Ioctl])
                .grant([BlkFilePermissions::Ioctl])
                .grant([SockFilePermissions::Ioctl])
                .grant([FifoFilePermissions::Ioctl]),
            // Talos maps filesystem `getattr` here, not under getattr; kept as
            // Talos has it.
            CompositePermission::FsRelabelFrom => CompositePermissionDefinition::new(self)
                .grant([
                    FilesystemPermissions::GetAttr,
                    FilesystemPermissions::RelabelFrom,
                ])
                .grant([FilePermissions::RelabelFrom])
                .grant([DirPermissions::RelabelFrom])
                .grant([LnkFilePermissions::RelabelFrom])
                .grant([ChrFilePermissions::RelabelFrom])
                .grant([BlkFilePermissions::RelabelFrom])
                .grant([SockFilePermissions::RelabelFrom])
                .grant([FifoFilePermissions::RelabelFrom]),
            CompositePermission::FsRelabelTo => CompositePermissionDefinition::new(self)
                .grant([FilesystemPermissions::RelabelTo])
                .grant([FilePermissions::RelabelTo])
                .grant([DirPermissions::RelabelTo])
                .grant([LnkFilePermissions::RelabelTo])
                .grant([ChrFilePermissions::RelabelTo])
                .grant([BlkFilePermissions::RelabelTo])
                .grant([SockFilePermissions::RelabelTo])
                .grant([FifoFilePermissions::RelabelTo]),
            CompositePermission::FsMountOn => CompositePermissionDefinition::new(self)
                .grant([FilePermissions::MountOn])
                .grant([DirPermissions::MountOn])
                .grant([LnkFilePermissions::MountOn])
                .grant([ChrFilePermissions::MountOn])
                .grant([BlkFilePermissions::MountOn])
                .grant([SockFilePermissions::MountOn])
                .grant([FifoFilePermissions::MountOn]),
            CompositePermission::ProcessFull => CompositePermissionDefinition::new(self).grant(
                ProcessPermissions::iter()
                    .filter(|permission| *permission != ProcessPermissions::Ptrace),
            ),
            CompositePermission::ProcessSignal => CompositePermissionDefinition::new(self).grant([
                ProcessPermissions::SigChld,
                ProcessPermissions::SigInh,
                ProcessPermissions::SigKill,
                ProcessPermissions::Signal,
                ProcessPermissions::SigNull,
                ProcessPermissions::SigStop,
            ]),
        }
    }
}
