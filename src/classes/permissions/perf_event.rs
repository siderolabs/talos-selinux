// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `perf_event` object class.
///
/// Covers perf events created with `perf_event_open(2)`: hardware and software counters,
/// tracepoints, and the like. An event takes the label of the process that opened it, and later
/// reads, writes and fd passing are checked against that label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PerfEventPermissions {
    /// Open a perf event (`perf_event_open(2)`).
    Open,
    /// Monitor all processes on a CPU (CPU-wide events).
    Cpu,
    /// Monitor kernel activity when `perf_event_paranoid` would otherwise forbid it.
    Kernel,
    /// Use tracepoint events and read their raw data.
    Tracepoint,
    /// Read a perf event's counters or samples.
    Read,
    /// Change a perf event, e.g. `ioctl(2)` with `PERF_EVENT_IOC_SET_FILTER`.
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
