// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `anon_inode` object class.
///
/// Covers anonymous inodes: file descriptors with no backing path, handed out by the kernel's
/// anon_inode layer. Only subsystems that ask for a private, labeled inode are checked under this
/// class, notably `userfaultfd(2)` and, on newer kernels, io_uring; their label comes from a named
/// `type_transition` on the creating domain (e.g. `"[userfaultfd]"`, `"[io_uring]"`). The common
/// anon-inode fds (`eventfd`, `signalfd`, `timerfd`, `epoll`) share one inode and are not checked
/// here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum AnonInodePermissions {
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

impl Display for AnonInodePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnonInodePermissions::Ioctl => write!(f, "ioctl"),
            AnonInodePermissions::Read => write!(f, "read"),
            AnonInodePermissions::Write => write!(f, "write"),
            AnonInodePermissions::Create => write!(f, "create"),
            AnonInodePermissions::GetAttr => write!(f, "getattr"),
            AnonInodePermissions::SetAttr => write!(f, "setattr"),
            AnonInodePermissions::Lock => write!(f, "lock"),
            AnonInodePermissions::RelabelFrom => write!(f, "relabelfrom"),
            AnonInodePermissions::RelabelTo => write!(f, "relabelto"),
            AnonInodePermissions::Append => write!(f, "append"),
            AnonInodePermissions::Map => write!(f, "map"),
            AnonInodePermissions::Unlink => write!(f, "unlink"),
            AnonInodePermissions::Link => write!(f, "link"),
            AnonInodePermissions::Rename => write!(f, "rename"),
            AnonInodePermissions::Execute => write!(f, "execute"),
            AnonInodePermissions::QuotaOn => write!(f, "quotaon"),
            AnonInodePermissions::MountOn => write!(f, "mounton"),
            AnonInodePermissions::AuditAccess => write!(f, "audit_access"),
            AnonInodePermissions::Open => write!(f, "open"),
            AnonInodePermissions::ExecMod => write!(f, "execmod"),
            AnonInodePermissions::Watch => write!(f, "watch"),
            AnonInodePermissions::WatchMount => write!(f, "watch_mount"),
            AnonInodePermissions::WatchSb => write!(f, "watch_sb"),
            AnonInodePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            AnonInodePermissions::WatchReads => write!(f, "watch_reads"),
            AnonInodePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for AnonInodePermissions {
    const CLASS: ObjectClass = ObjectClass::AnonInode;
}
