// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `memfd_file` object class.
///
/// Covers anonymous in-memory files created with `memfd_create(2)`. Only used when the policy
/// enables the `memfd_class` capability, which also gives memfds a type transition of their own;
/// otherwise they are checked as tmpfs `file`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum MemfdFilePermissions {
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
    /// Execute the file in the caller's own domain, without a domain transition.
    ExecuteNoTrans,
    /// Enter a domain by executing this file in a domain transition.
    Entrypoint,
}

impl Display for MemfdFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemfdFilePermissions::Ioctl => write!(f, "ioctl"),
            MemfdFilePermissions::Read => write!(f, "read"),
            MemfdFilePermissions::Write => write!(f, "write"),
            MemfdFilePermissions::Create => write!(f, "create"),
            MemfdFilePermissions::GetAttr => write!(f, "getattr"),
            MemfdFilePermissions::SetAttr => write!(f, "setattr"),
            MemfdFilePermissions::Lock => write!(f, "lock"),
            MemfdFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            MemfdFilePermissions::RelabelTo => write!(f, "relabelto"),
            MemfdFilePermissions::Append => write!(f, "append"),
            MemfdFilePermissions::Map => write!(f, "map"),
            MemfdFilePermissions::Unlink => write!(f, "unlink"),
            MemfdFilePermissions::Link => write!(f, "link"),
            MemfdFilePermissions::Rename => write!(f, "rename"),
            MemfdFilePermissions::Execute => write!(f, "execute"),
            MemfdFilePermissions::QuotaOn => write!(f, "quotaon"),
            MemfdFilePermissions::MountOn => write!(f, "mounton"),
            MemfdFilePermissions::AuditAccess => write!(f, "audit_access"),
            MemfdFilePermissions::Open => write!(f, "open"),
            MemfdFilePermissions::ExecMod => write!(f, "execmod"),
            MemfdFilePermissions::Watch => write!(f, "watch"),
            MemfdFilePermissions::WatchMount => write!(f, "watch_mount"),
            MemfdFilePermissions::WatchSb => write!(f, "watch_sb"),
            MemfdFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            MemfdFilePermissions::WatchReads => write!(f, "watch_reads"),
            MemfdFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
            MemfdFilePermissions::ExecuteNoTrans => write!(f, "execute_no_trans"),
            MemfdFilePermissions::Entrypoint => write!(f, "entrypoint"),
        }
    }
}

impl PermissionSet for MemfdFilePermissions {
    const CLASS: ObjectClass = ObjectClass::MemfdFile;
}
