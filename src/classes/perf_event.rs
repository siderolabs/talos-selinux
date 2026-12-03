use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `perf_event` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PerfEventPermissions {
    Open,
    Cpu,
    Kernel,
    Tracepoint,
    Read,
    Write,
}

impl Display for PerfEventPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PerfEventPermissions::Open => write!(f, "open"),
            PerfEventPermissions::Cpu => write!(f, "cpu"),
            PerfEventPermissions::Kernel => write!(f, "kernel"),
            PerfEventPermissions::Tracepoint => write!(f, "tracepoint"),
            PerfEventPermissions::Read => write!(f, "read"),
            PerfEventPermissions::Write => write!(f, "write"),
        }
    }
}

impl PermissionSet for PerfEventPermissions {
    const CLASS: ObjectClass = ObjectClass::PerfEvent;
}
