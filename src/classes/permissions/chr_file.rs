// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `chr_file` object class.
///
/// Covers character device nodes (`S_IFCHR`), e.g. `/dev/null`, `/dev/tty*`, `/dev/kvm`,
/// `/dev/fuse`, `/dev/net/tun` and GPU devices. As with `blk_file`, the label belongs to the
/// device node, not the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ChrFilePermissions {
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

impl Display for ChrFilePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChrFilePermissions::Ioctl => write!(f, "ioctl"),
            ChrFilePermissions::Read => write!(f, "read"),
            ChrFilePermissions::Write => write!(f, "write"),
            ChrFilePermissions::Create => write!(f, "create"),
            ChrFilePermissions::GetAttr => write!(f, "getattr"),
            ChrFilePermissions::SetAttr => write!(f, "setattr"),
            ChrFilePermissions::Lock => write!(f, "lock"),
            ChrFilePermissions::RelabelFrom => write!(f, "relabelfrom"),
            ChrFilePermissions::RelabelTo => write!(f, "relabelto"),
            ChrFilePermissions::Append => write!(f, "append"),
            ChrFilePermissions::Map => write!(f, "map"),
            ChrFilePermissions::Unlink => write!(f, "unlink"),
            ChrFilePermissions::Link => write!(f, "link"),
            ChrFilePermissions::Rename => write!(f, "rename"),
            ChrFilePermissions::Execute => write!(f, "execute"),
            ChrFilePermissions::QuotaOn => write!(f, "quotaon"),
            ChrFilePermissions::MountOn => write!(f, "mounton"),
            ChrFilePermissions::AuditAccess => write!(f, "audit_access"),
            ChrFilePermissions::Open => write!(f, "open"),
            ChrFilePermissions::ExecMod => write!(f, "execmod"),
            ChrFilePermissions::Watch => write!(f, "watch"),
            ChrFilePermissions::WatchMount => write!(f, "watch_mount"),
            ChrFilePermissions::WatchSb => write!(f, "watch_sb"),
            ChrFilePermissions::WatchWithPerm => write!(f, "watch_with_perm"),
            ChrFilePermissions::WatchReads => write!(f, "watch_reads"),
            ChrFilePermissions::WatchMountNs => write!(f, "watch_mountns"),
        }
    }
}

impl PermissionSet for ChrFilePermissions {
    const CLASS: ObjectClass = ObjectClass::ChrFile;
}
