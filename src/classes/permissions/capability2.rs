// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `capability2` object class.
///
/// Covers POSIX capabilities numbered 32 and up (`CAP_MAC_OVERRIDE` onwards, including
/// `CAP_SYSLOG`, `CAP_BPF`, `CAP_PERFMON` and `CAP_CHECKPOINT_RESTORE`), split out of
/// `capability` because a class holds at most 32 permissions. Otherwise it works the same: the
/// target is always `self`, and the check comes on top of holding the capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Capability2Permissions {
    /// `CAP_MAC_OVERRIDE`: override mandatory access control; not used by SELinux.
    MacOverride,
    /// `CAP_MAC_ADMIN`: change MAC configuration; under SELinux, set labels the policy does not know.
    MacAdmin,
    /// `CAP_SYSLOG`: read and control the kernel log (`syslog(2)`).
    Syslog,
    /// `CAP_WAKE_ALARM`: set timers that wake the system from suspend.
    WakeAlarm,
    /// `CAP_BLOCK_SUSPEND`: block system suspend (`EPOLLWAKEUP`).
    BlockSuspend,
    /// `CAP_AUDIT_READ`: read the audit log through a multicast netlink socket.
    AuditRead,
    /// `CAP_PERFMON`: use performance monitoring (`perf_event_open(2)`).
    Perfmon,
    /// `CAP_BPF`: use privileged BPF operations.
    Bpf,
    /// `CAP_CHECKPOINT_RESTORE`: checkpoint and restore operations, e.g. choosing the PID of a new process.
    CheckpointRestore,
}

impl Display for Capability2Permissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Capability2Permissions::MacOverride => write!(f, "mac_override"),
            Capability2Permissions::MacAdmin => write!(f, "mac_admin"),
            Capability2Permissions::Syslog => write!(f, "syslog"),
            Capability2Permissions::WakeAlarm => write!(f, "wake_alarm"),
            Capability2Permissions::BlockSuspend => write!(f, "block_suspend"),
            Capability2Permissions::AuditRead => write!(f, "audit_read"),
            Capability2Permissions::Perfmon => write!(f, "perfmon"),
            Capability2Permissions::Bpf => write!(f, "bpf"),
            Capability2Permissions::CheckpointRestore => write!(f, "checkpoint_restore"),
        }
    }
}

impl PermissionSet for Capability2Permissions {
    const CLASS: ObjectClass = ObjectClass::Capability2;
}
