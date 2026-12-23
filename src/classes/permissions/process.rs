// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `process` object class.
///
/// Covers processes (tasks). The target is the domain of the process being acted on, or `self`
/// for things a process does to itself. That spans signals, `ptrace(2)`, domain transitions,
/// scheduling and rlimits, writes to `/proc/self/attr/*` (`setexec`, `setfscreate`, ...), and
/// executable-memory checks (`execmem`, `execstack`, `execheap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ProcessPermissions {
    /// Create a child process (`fork(2)`, `clone(2)`).
    Fork,
    /// Transition to a new domain on `execve(2)`; the target is the new domain.
    Transition,
    /// Send `SIGCHLD` to the process.
    SigChld,
    /// Send `SIGKILL` to the process.
    SigKill,
    /// Send `SIGSTOP` to the process.
    SigStop,
    /// Send the null signal (signal 0), used to probe whether a process exists.
    SigNull,
    /// Send any signal other than `SIGCHLD`, `SIGKILL`, `SIGSTOP` or the null signal.
    Signal,
    /// Trace or debug the process (`ptrace(2)`), including attaching and reading its memory.
    Ptrace,
    /// Read scheduling policy and priority (`sched_getscheduler(2)`, `getpriority(2)`).
    GetSched,
    /// Change scheduling policy and priority (`sched_setscheduler(2)`, `setpriority(2)`).
    SetSched,
    /// Read the process's session ID (`getsid(2)`).
    GetSession,
    /// Read the process's process group ID (`getpgid(2)`).
    GetPgid,
    /// Change the process's process group ID (`setpgid(2)`).
    SetPgid,
    /// Read the process's capability sets (`capget(2)`).
    GetCap,
    /// Change the process's capability sets (`capset(2)`).
    SetCap,
    /// Share state with a child on `clone(2)`; legacy, no longer checked by modern kernels.
    Share,
    /// Read the process's security context via `/proc/<pid>/attr/*` (`getpidcon(3)`).
    GetAttr,
    /// Set the context used for the next `execve(2)` via `/proc/self/attr/exec` (`setexeccon(3)`).
    SetExec,
    /// Set the context for newly created files via `/proc/self/attr/fscreate` (`setfscreatecon(3)`).
    SetFsCreate,
    /// Skip `AT_SECURE` secure-exec mode on a domain transition, keeping e.g. `LD_PRELOAD`.
    NoAtSecure,
    /// Inherit signal state (pending signals, itimers) across a domain transition.
    SigInh,
    /// Change another process's resource limits (`prlimit(2)`).
    SetRlimit,
    /// Inherit resource limits across a domain transition instead of resetting them.
    RlimitInh,
    /// Change domain without `execve(2)` via `/proc/self/attr/current` (`setcon(3)`); the target is the new domain.
    DynTransition,
    /// Write `/proc/self/attr/current` at all; required alongside `DynTransition`.
    SetCurrent,
    /// Map anonymous or writable private memory as executable (`mmap(2)`/`mprotect(2)` with `PROT_EXEC`).
    ExecMem,
    /// Make the main thread's stack executable.
    ExecStack,
    /// Make the heap (`brk(2)` region) executable.
    ExecHeap,
    /// Set the context for newly created keys via `/proc/self/attr/keycreate` (`setkeycreatecon(3)`).
    SetKeyCreate,
    /// Set the context for newly created sockets via `/proc/self/attr/sockcreate` (`setsockcreatecon(3)`).
    SetSockCreate,
    /// Read another process's resource limits (`prlimit(2)`).
    GetRlimit,
}

impl Display for ProcessPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProcessPermissions::Fork => write!(f, "fork"),
            ProcessPermissions::Transition => write!(f, "transition"),
            ProcessPermissions::SigChld => write!(f, "sigchld"),
            ProcessPermissions::SigKill => write!(f, "sigkill"),
            ProcessPermissions::SigStop => write!(f, "sigstop"),
            ProcessPermissions::SigNull => write!(f, "signull"),
            ProcessPermissions::Signal => write!(f, "signal"),
            ProcessPermissions::Ptrace => write!(f, "ptrace"),
            ProcessPermissions::GetSched => write!(f, "getsched"),
            ProcessPermissions::SetSched => write!(f, "setsched"),
            ProcessPermissions::GetSession => write!(f, "getsession"),
            ProcessPermissions::GetPgid => write!(f, "getpgid"),
            ProcessPermissions::SetPgid => write!(f, "setpgid"),
            ProcessPermissions::GetCap => write!(f, "getcap"),
            ProcessPermissions::SetCap => write!(f, "setcap"),
            ProcessPermissions::Share => write!(f, "share"),
            ProcessPermissions::GetAttr => write!(f, "getattr"),
            ProcessPermissions::SetExec => write!(f, "setexec"),
            ProcessPermissions::SetFsCreate => write!(f, "setfscreate"),
            ProcessPermissions::NoAtSecure => write!(f, "noatsecure"),
            ProcessPermissions::SigInh => write!(f, "siginh"),
            ProcessPermissions::SetRlimit => write!(f, "setrlimit"),
            ProcessPermissions::RlimitInh => write!(f, "rlimitinh"),
            ProcessPermissions::DynTransition => write!(f, "dyntransition"),
            ProcessPermissions::SetCurrent => write!(f, "setcurrent"),
            ProcessPermissions::ExecMem => write!(f, "execmem"),
            ProcessPermissions::ExecStack => write!(f, "execstack"),
            ProcessPermissions::ExecHeap => write!(f, "execheap"),
            ProcessPermissions::SetKeyCreate => write!(f, "setkeycreate"),
            ProcessPermissions::SetSockCreate => write!(f, "setsockcreate"),
            ProcessPermissions::GetRlimit => write!(f, "getrlimit"),
        }
    }
}

impl ProcessPermissions {
    /// Every permission but `ptrace`: full control of a process, without
    /// tracing it. The Talos policy's `process_classes (full)`.
    pub(crate) fn all_but_ptrace() -> std::collections::HashSet<Self> {
        Self::into_set()
            .difference(&[Self::Ptrace].into())
            .copied()
            .collect()
    }
}

impl PermissionSet for ProcessPermissions {
    const CLASS: ObjectClass = ObjectClass::Process;
}
