use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `process` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ProcessPermissions {
    Fork,
    Transition,
    SigChld,
    SigKill,
    SigStop,
    SigNull,
    Signal,
    Ptrace,
    GetSched,
    SetSched,
    GetSession,
    GetPgid,
    SetPgid,
    GetCap,
    SetCap,
    Share,
    GetAttr,
    SetExec,
    SetFsCreate,
    NoAtSecure,
    SigInh,
    SetRlimit,
    RlimitInh,
    DynTransition,
    SetCurrent,
    ExecMem,
    ExecStack,
    ExecHeap,
    SetKeyCreate,
    SetSockCreate,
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

impl PermissionSet for ProcessPermissions {
    const CLASS: ObjectClass = ObjectClass::Process;
}
