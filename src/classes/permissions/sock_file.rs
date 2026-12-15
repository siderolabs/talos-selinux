// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `sock_file` object class.
///
/// Covers the filesystem node (`S_IFSOCK`) that `bind(2)` creates for a pathname `AF_UNIX`
/// socket, e.g. `/run/containerd/containerd.sock`, not the socket itself. Connecting to one takes
/// `write` on this node plus `connectto` (stream) or `sendto` (datagram) on the listening socket's
/// domain. Abstract and unnamed unix sockets have no such node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SockFilePermissions {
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

impl Display for SockFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SockFilePermissions::Ioctl => write!(f, "ioctl"),
            SockFilePermissions::Read => write!(f, "read"),
            SockFilePermissions::Write => write!(f, "write"),
            SockFilePermissions::Create => write!(f, "create"),
            SockFilePermissions::GetAttr => write!(f, "getattr"),
            SockFilePermissions::SetAttr => write!(f, "setattr"),
            SockFilePermissions::Lock => write!(f, "lock"),
            SockFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            SockFilePermissions::RelabelTo => write!(f, "relabelto"),
            SockFilePermissions::Append => write!(f, "append"),
            SockFilePermissions::Map => write!(f, "map"),
            SockFilePermissions::Unlink => write!(f, "unlink"),
            SockFilePermissions::Link => write!(f, "link"),
            SockFilePermissions::Rename => write!(f, "rename"),
            SockFilePermissions::Execute => write!(f, "execute"),
            SockFilePermissions::QuotaOn => write!(f, "quotaon"),
            SockFilePermissions::MountOn => write!(f, "mounton"),
            SockFilePermissions::AuditAccess => write!(f, "audit_access"),
            SockFilePermissions::Open => write!(f, "open"),
            SockFilePermissions::ExecMod => write!(f, "execmod"),
            SockFilePermissions::Watch => write!(f, "watch"),
            SockFilePermissions::WatchMount => write!(f, "watch_mount"),
            SockFilePermissions::WatchSb => write!(f, "watch_sb"),
            SockFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            SockFilePermissions::WatchReads => write!(f, "watch_reads"),
            SockFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for SockFilePermissions {
    const CLASS: ObjectClass = ObjectClass::SockFile;
}
