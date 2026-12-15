// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `lnk_file` object class.
///
/// Covers symbolic links themselves. `read` gates both `readlink(2)` and following the link during
/// path lookup; whatever the link points to is checked separately under its own class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum LnkFilePermissions {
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

impl Display for LnkFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LnkFilePermissions::Ioctl => write!(f, "ioctl"),
            LnkFilePermissions::Read => write!(f, "read"),
            LnkFilePermissions::Write => write!(f, "write"),
            LnkFilePermissions::Create => write!(f, "create"),
            LnkFilePermissions::GetAttr => write!(f, "getattr"),
            LnkFilePermissions::SetAttr => write!(f, "setattr"),
            LnkFilePermissions::Lock => write!(f, "lock"),
            LnkFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            LnkFilePermissions::RelabelTo => write!(f, "relabelto"),
            LnkFilePermissions::Append => write!(f, "append"),
            LnkFilePermissions::Map => write!(f, "map"),
            LnkFilePermissions::Unlink => write!(f, "unlink"),
            LnkFilePermissions::Link => write!(f, "link"),
            LnkFilePermissions::Rename => write!(f, "rename"),
            LnkFilePermissions::Execute => write!(f, "execute"),
            LnkFilePermissions::QuotaOn => write!(f, "quotaon"),
            LnkFilePermissions::MountOn => write!(f, "mounton"),
            LnkFilePermissions::AuditAccess => write!(f, "audit_access"),
            LnkFilePermissions::Open => write!(f, "open"),
            LnkFilePermissions::ExecMod => write!(f, "execmod"),
            LnkFilePermissions::Watch => write!(f, "watch"),
            LnkFilePermissions::WatchMount => write!(f, "watch_mount"),
            LnkFilePermissions::WatchSb => write!(f, "watch_sb"),
            LnkFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            LnkFilePermissions::WatchReads => write!(f, "watch_reads"),
            LnkFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for LnkFilePermissions {
    const CLASS: ObjectClass = ObjectClass::LnkFile;
}
