// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `cap2_userns` object class.
///
/// The `capability2` checks for capabilities exercised in a non-initial user namespace, i.e.
/// capabilities a process holds only relative to a child user namespace, as in rootless or
/// user-namespaced containers. The target is always the process's own domain (`self`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Cap2UsernsPermissions {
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

impl Display for Cap2UsernsPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Cap2UsernsPermissions::MacOverride => write!(f, "mac_override"),
            Cap2UsernsPermissions::MacAdmin => write!(f, "mac_admin"),
            Cap2UsernsPermissions::Syslog => write!(f, "syslog"),
            Cap2UsernsPermissions::WakeAlarm => write!(f, "wake_alarm"),
            Cap2UsernsPermissions::BlockSuspend => write!(f, "block_suspend"),
            Cap2UsernsPermissions::AuditRead => write!(f, "audit_read"),
            Cap2UsernsPermissions::Perfmon => write!(f, "perfmon"),
            Cap2UsernsPermissions::Bpf => write!(f, "bpf"),
            Cap2UsernsPermissions::CheckpointRestore => write!(f, "checkpoint_restore"),
        }
    }
}

impl PermissionSet for Cap2UsernsPermissions {
    const CLASS: ObjectClass = ObjectClass::Cap2Userns;
}
