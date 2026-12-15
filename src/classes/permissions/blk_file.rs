// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `blk_file` object class.
///
/// Covers block device nodes (`S_IFBLK`), e.g. `/dev/sda`, `/dev/nvme0n1`, `/dev/loop0`,
/// `/dev/dm-*`. The label belongs to the device node's inode, not the device itself: two nodes
/// for the same device can carry different labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum BlkFilePermissions {
    /// Issue `ioctl(2)` requests.
    Ioctl,
    /// Read the contents.
    Read,
    /// Write the contents.
    Write,
    /// Create a new object of this class.
    Create,
    /// Read attributes, e.g. with `stat(2)`.
    GetAttr,
    /// Change attributes: mode, ownership, timestamps (`chmod`, `chown`, `utimes`).
    SetAttr,
    /// Take a lock (`flock(2)`, `fcntl(2)` locks).
    Lock,
    /// Change the label of an object away from this type.
    RelabelFrom,
    /// Change the label of an object to this type.
    RelabelTo,
    /// Write in append-only mode (`O_APPEND`).
    Append,
    /// Memory-map the object (`mmap(2)`).
    Map,
    /// Remove a name of the object (`unlink(2)`).
    Unlink,
    /// Create a hard link to the object.
    Link,
    /// Rename the object.
    Rename,
    /// Execute the object (`execve(2)`, or map it executable).
    Execute,
    /// Use the object as a quota file (`quotactl(2)` `Q_QUOTAON`).
    QuotaOn,
    /// Mount a filesystem on top of the object.
    MountOn,
    /// Checked when `access(2)` probes the object; only decides auditing, never denies.
    AuditAccess,
    /// Open the object (`open(2)`).
    Open,
    /// Execute a private file mapping that has been modified, e.g. by text relocations.
    ExecMod,
    /// Add an fsnotify (inotify, fanotify) watch on the object.
    Watch,
    /// Add an fsnotify watch on the mount containing the object.
    WatchMount,
    /// Add an fsnotify watch on the filesystem containing the object.
    WatchSb,
    /// Add an fanotify watch that can allow or deny access (permission events).
    WatchWithPerm,
    /// Add an fsnotify watch that reports reads of the object.
    WatchReads,
    /// Add an fanotify watch on mount namespace changes.
    WatchMountNs,
}

impl Display for BlkFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlkFilePermissions::Ioctl => write!(f, "ioctl"),
            BlkFilePermissions::Read => write!(f, "read"),
            BlkFilePermissions::Write => write!(f, "write"),
            BlkFilePermissions::Create => write!(f, "create"),
            BlkFilePermissions::GetAttr => write!(f, "getattr"),
            BlkFilePermissions::SetAttr => write!(f, "setattr"),
            BlkFilePermissions::Lock => write!(f, "lock"),
            BlkFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            BlkFilePermissions::RelabelTo => write!(f, "relabelto"),
            BlkFilePermissions::Append => write!(f, "append"),
            BlkFilePermissions::Map => write!(f, "map"),
            BlkFilePermissions::Unlink => write!(f, "unlink"),
            BlkFilePermissions::Link => write!(f, "link"),
            BlkFilePermissions::Rename => write!(f, "rename"),
            BlkFilePermissions::Execute => write!(f, "execute"),
            BlkFilePermissions::QuotaOn => write!(f, "quotaon"),
            BlkFilePermissions::MountOn => write!(f, "mounton"),
            BlkFilePermissions::AuditAccess => write!(f, "audit_access"),
            BlkFilePermissions::Open => write!(f, "open"),
            BlkFilePermissions::ExecMod => write!(f, "execmod"),
            BlkFilePermissions::Watch => write!(f, "watch"),
            BlkFilePermissions::WatchMount => write!(f, "watch_mount"),
            BlkFilePermissions::WatchSb => write!(f, "watch_sb"),
            BlkFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            BlkFilePermissions::WatchReads => write!(f, "watch_reads"),
            BlkFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for BlkFilePermissions {
    const CLASS: ObjectClass = ObjectClass::BlkFile;
}
