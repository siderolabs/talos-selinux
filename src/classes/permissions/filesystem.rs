// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `filesystem` object class.
///
/// Covers mounted filesystems (superblocks) as a whole, rather than the files on them. The target
/// is the filesystem's own label, set by `fs_use_*`, `genfscon` or a `context=` mount option.
/// Besides mounting, unmounting, remounting and `statfs(2)`, it holds `associate`, which decides
/// which file types may exist on the filesystem at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum FilesystemPermissions {
    /// Mount the filesystem (`mount(2)`).
    Mount,
    /// Change the filesystem's mount options (`mount(2)` with `MS_REMOUNT`).
    Remount,
    /// Unmount the filesystem (`umount(2)`).
    Unmount,
    /// Read filesystem statistics (`statfs(2)`).
    GetAttr,
    /// Change the filesystem's label away from this type, e.g. with the `context=` mount option.
    RelabelFrom,
    /// Change the filesystem's label to this type, e.g. with the `context=` mount option.
    RelabelTo,
    /// Create files of the source type on a filesystem of the target type.
    Associate,
    /// Change disk quotas (`quotactl(2)`).
    QuotaMod,
    /// Read disk quotas (`quotactl(2)`).
    QuotaGet,
    /// Watch the whole filesystem for events (fanotify `FAN_MARK_FILESYSTEM`).
    Watch,
}

impl Display for FilesystemPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilesystemPermissions::Mount => write!(f, "mount"),
            FilesystemPermissions::Remount => write!(f, "remount"),
            FilesystemPermissions::Unmount => write!(f, "unmount"),
            FilesystemPermissions::GetAttr => write!(f, "getattr"),
            FilesystemPermissions::RelabelFrom => write!(f, "relabelfrom"),
            FilesystemPermissions::RelabelTo => write!(f, "relabelto"),
            FilesystemPermissions::Associate => write!(f, "associate"),
            FilesystemPermissions::QuotaMod => write!(f, "quotamod"),
            FilesystemPermissions::QuotaGet => write!(f, "quotaget"),
            FilesystemPermissions::Watch => write!(f, "watch"),
        }
    }
}

impl PermissionSet for FilesystemPermissions {
    const CLASS: ObjectClass = ObjectClass::Filesystem;
}
