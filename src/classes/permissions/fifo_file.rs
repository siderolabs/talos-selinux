// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `fifo_file` object class.
///
/// Covers named pipes (`S_IFIFO`, created with `mkfifo(3)`) and anonymous pipes from `pipe(2)`.
/// Anonymous pipes live on pipefs and, with the usual `fs_use_task pipefs` rule, are labeled with
/// the domain of the process that created them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum FifoFilePermissions {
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

impl Display for FifoFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FifoFilePermissions::Ioctl => write!(f, "ioctl"),
            FifoFilePermissions::Read => write!(f, "read"),
            FifoFilePermissions::Write => write!(f, "write"),
            FifoFilePermissions::Create => write!(f, "create"),
            FifoFilePermissions::GetAttr => write!(f, "getattr"),
            FifoFilePermissions::SetAttr => write!(f, "setattr"),
            FifoFilePermissions::Lock => write!(f, "lock"),
            FifoFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            FifoFilePermissions::RelabelTo => write!(f, "relabelto"),
            FifoFilePermissions::Append => write!(f, "append"),
            FifoFilePermissions::Map => write!(f, "map"),
            FifoFilePermissions::Unlink => write!(f, "unlink"),
            FifoFilePermissions::Link => write!(f, "link"),
            FifoFilePermissions::Rename => write!(f, "rename"),
            FifoFilePermissions::Execute => write!(f, "execute"),
            FifoFilePermissions::QuotaOn => write!(f, "quotaon"),
            FifoFilePermissions::MountOn => write!(f, "mounton"),
            FifoFilePermissions::AuditAccess => write!(f, "audit_access"),
            FifoFilePermissions::Open => write!(f, "open"),
            FifoFilePermissions::ExecMod => write!(f, "execmod"),
            FifoFilePermissions::Watch => write!(f, "watch"),
            FifoFilePermissions::WatchMount => write!(f, "watch_mount"),
            FifoFilePermissions::WatchSb => write!(f, "watch_sb"),
            FifoFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            FifoFilePermissions::WatchReads => write!(f, "watch_reads"),
            FifoFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for FifoFilePermissions {
    const CLASS: ObjectClass = ObjectClass::FifoFile;
}
