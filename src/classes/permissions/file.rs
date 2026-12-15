// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `file` object class.
///
/// Covers regular files (`S_IFREG`). That includes some things that don't look like files: POSIX
/// shared memory and named semaphores (files on the tmpfs at `/dev/shm`), POSIX message queues
/// (files on the mqueue filesystem), and `memfd_create(2)` files unless the policy enables
/// `memfd_class`. It is also the fallback for any inode whose type maps to no other class, such as
/// the shared anon inode behind `eventfd`, `signalfd`, `timerfd` and `epoll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum FilePermissions {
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

impl Display for FilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilePermissions::Ioctl => write!(f, "ioctl"),
            FilePermissions::Read => write!(f, "read"),
            FilePermissions::Write => write!(f, "write"),
            FilePermissions::Create => write!(f, "create"),
            FilePermissions::GetAttr => write!(f, "getattr"),
            FilePermissions::SetAttr => write!(f, "setattr"),
            FilePermissions::Lock => write!(f, "lock"),
            FilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            FilePermissions::RelabelTo => write!(f, "relabelto"),
            FilePermissions::Append => write!(f, "append"),
            FilePermissions::Map => write!(f, "map"),
            FilePermissions::Unlink => write!(f, "unlink"),
            FilePermissions::Link => write!(f, "link"),
            FilePermissions::Rename => write!(f, "rename"),
            FilePermissions::Execute => write!(f, "execute"),
            FilePermissions::QuotaOn => write!(f, "quotaon"),
            FilePermissions::MountOn => write!(f, "mounton"),
            FilePermissions::AuditAccess => write!(f, "audit_access"),
            FilePermissions::Open => write!(f, "open"),
            FilePermissions::ExecMod => write!(f, "execmod"),
            FilePermissions::Watch => write!(f, "watch"),
            FilePermissions::WatchMount => write!(f, "watch_mount"),
            FilePermissions::WatchSb => write!(f, "watch_sb"),
            FilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            FilePermissions::WatchReads => write!(f, "watch_reads"),
            FilePermissions::WatchMountNs => write!(f, "watch_mountns"),
            FilePermissions::ExecuteNoTrans => write!(f, "execute_no_trans"),
            FilePermissions::Entrypoint => write!(f, "entrypoint"),
        }
    }
}

impl PermissionSet for FilePermissions {
    const CLASS: ObjectClass = ObjectClass::File;
}
