// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `dir` object class.
///
/// Covers directories. Besides operations on a directory itself, this class gates its entries:
/// `search` to traverse it during path lookup, `add_name`/`remove_name` to create, link, rename or
/// delete anything inside it, and `reparent` to move a subdirectory to another parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum DirPermissions {
    /// Issue `ioctl(2)` requests.
    Ioctl,
    /// List the directory's entries (`getdents(2)`).
    Read,
    /// Change the directory's entries.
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
    /// Add an entry to the directory.
    AddName,
    /// Remove an entry from the directory.
    RemoveName,
    /// Move a subdirectory into a different parent directory.
    Reparent,
    /// Look up entries by name, e.g. while walking a path.
    Search,
    /// Remove the directory (`rmdir(2)`).
    Rmdir,
}

impl Display for DirPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DirPermissions::Ioctl => write!(f, "ioctl"),
            DirPermissions::Read => write!(f, "read"),
            DirPermissions::Write => write!(f, "write"),
            DirPermissions::Create => write!(f, "create"),
            DirPermissions::GetAttr => write!(f, "getattr"),
            DirPermissions::SetAttr => write!(f, "setattr"),
            DirPermissions::Lock => write!(f, "lock"),
            DirPermissions::RelabelFrom => write!(f, "relabelfrom"),
            DirPermissions::RelabelTo => write!(f, "relabelto"),
            DirPermissions::Append => write!(f, "append"),
            DirPermissions::Map => write!(f, "map"),
            DirPermissions::Unlink => write!(f, "unlink"),
            DirPermissions::Link => write!(f, "link"),
            DirPermissions::Rename => write!(f, "rename"),
            DirPermissions::Execute => write!(f, "execute"),
            DirPermissions::QuotaOn => write!(f, "quotaon"),
            DirPermissions::MountOn => write!(f, "mounton"),
            DirPermissions::AuditAccess => write!(f, "audit_access"),
            DirPermissions::Open => write!(f, "open"),
            DirPermissions::ExecMod => write!(f, "execmod"),
            DirPermissions::Watch => write!(f, "watch"),
            DirPermissions::WatchMount => write!(f, "watch_mount"),
            DirPermissions::WatchSb => write!(f, "watch_sb"),
            DirPermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            DirPermissions::WatchReads => write!(f, "watch_reads"),
            DirPermissions::WatchMountNs => write!(f, "watch_mountns"),
            DirPermissions::AddName => write!(f, "add_name"),
            DirPermissions::RemoveName => write!(f, "remove_name"),
            DirPermissions::Reparent => write!(f, "reparent"),
            DirPermissions::Search => write!(f, "search"),
            DirPermissions::Rmdir => write!(f, "rmdir"),
        }
    }
}

impl PermissionSet for DirPermissions {
    const CLASS: ObjectClass = ObjectClass::Dir;
}
