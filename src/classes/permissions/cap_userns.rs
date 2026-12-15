// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `cap_userns` object class.
///
/// The `capability` checks for capabilities exercised in a non-initial user namespace, i.e.
/// capabilities a process holds only relative to a child user namespace, as in rootless or
/// user-namespaced containers. The target is always the process's own domain (`self`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CapUsernsPermissions {
    /// `CAP_CHOWN`: change the owner and group of any file.
    Chown,
    /// `CAP_DAC_OVERRIDE`: bypass file read, write and execute permission checks.
    DacOverride,
    /// `CAP_DAC_READ_SEARCH`: bypass file read and directory read and search permission checks.
    DacReadSearch,
    /// `CAP_FOWNER`: bypass checks that require owning the file, e.g. `chmod`, `utimes`.
    Fowner,
    /// `CAP_FSETID`: keep the set-user-ID and set-group-ID bits when modifying a file.
    Fsetid,
    /// `CAP_KILL`: send signals to processes of other users.
    Kill,
    /// `CAP_SETGID`: change group IDs.
    SetGid,
    /// `CAP_SETUID`: change user IDs.
    SetUid,
    /// `CAP_SETPCAP`: add any capability to the inheritable set and drop them from the bounding set.
    SetPcap,
    /// `CAP_LINUX_IMMUTABLE`: set the immutable and append-only file attributes.
    LinuxImmutable,
    /// `CAP_NET_BIND_SERVICE`: bind to ports below 1024.
    NetBindService,
    /// `CAP_NET_BROADCAST`: broadcast and listen to multicast; unused by the kernel.
    NetBroadcast,
    /// `CAP_NET_ADMIN`: network administration: interfaces, routing, firewall and more.
    NetAdmin,
    /// `CAP_NET_RAW`: use raw and packet sockets.
    NetRaw,
    /// `CAP_IPC_LOCK`: lock memory (`mlock(2)`, `SHM_LOCK`).
    IpcLock,
    /// `CAP_IPC_OWNER`: bypass permission checks on System V IPC objects.
    IpcOwner,
    /// `CAP_SYS_MODULE`: load and unload kernel modules.
    SysModule,
    /// `CAP_SYS_RAWIO`: raw I/O, e.g. `iopl(2)`, `ioperm(2)`, `/dev/mem`.
    SysRawIo,
    /// `CAP_SYS_CHROOT`: use `chroot(2)`.
    SysChroot,
    /// `CAP_SYS_PTRACE`: trace any process with `ptrace(2)`.
    SysPtrace,
    /// `CAP_SYS_PACCT`: configure process accounting (`acct(2)`).
    SysPacct,
    /// `CAP_SYS_ADMIN`: a wide range of administration, e.g. `mount(2)`, `sethostname(2)`.
    SysAdmin,
    /// `CAP_SYS_BOOT`: reboot and load a new kernel (`reboot(2)`, `kexec_file_load(2)`).
    SysBoot,
    /// `CAP_SYS_NICE`: raise priority and change the scheduling of any process.
    SysNice,
    /// `CAP_SYS_RESOURCE`: override resource limits.
    SysResource,
    /// `CAP_SYS_TIME`: set the system clock.
    SysTime,
    /// `CAP_SYS_TTY_CONFIG`: configure terminals, e.g. `vhangup(2)`.
    SysTtyConfig,
    /// `CAP_MKNOD`: create device nodes (`mknod(2)`).
    Mknod,
    /// `CAP_LEASE`: take leases on files the caller does not own.
    Lease,
    /// `CAP_AUDIT_WRITE`: write records to the audit log.
    AuditWrite,
    /// `CAP_AUDIT_CONTROL`: enable and disable auditing and change audit rules.
    AuditControl,
    /// `CAP_SETFCAP`: set file capabilities.
    SetFcap,
}

impl Display for CapUsernsPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapUsernsPermissions::Chown => write!(f, "chown"),
            CapUsernsPermissions::DacOverride => write!(f, "dac_override"),
            CapUsernsPermissions::DacReadSearch => write!(f, "dac_read_search"),
            CapUsernsPermissions::Fowner => write!(f, "fowner"),
            CapUsernsPermissions::Fsetid => write!(f, "fsetid"),
            CapUsernsPermissions::Kill => write!(f, "kill"),
            CapUsernsPermissions::SetGid => write!(f, "setgid"),
            CapUsernsPermissions::SetUid => write!(f, "setuid"),
            CapUsernsPermissions::SetPcap => write!(f, "setpcap"),
            CapUsernsPermissions::LinuxImmutable => write!(f, "linux_immutable"),
            CapUsernsPermissions::NetBindService => write!(f, "net_bind_service"),
            CapUsernsPermissions::NetBroadcast => write!(f, "net_broadcast"),
            CapUsernsPermissions::NetAdmin => write!(f, "net_admin"),
            CapUsernsPermissions::NetRaw => write!(f, "net_raw"),
            CapUsernsPermissions::IpcLock => write!(f, "ipc_lock"),
            CapUsernsPermissions::IpcOwner => write!(f, "ipc_owner"),
            CapUsernsPermissions::SysModule => write!(f, "sys_module"),
            CapUsernsPermissions::SysRawIo => write!(f, "sys_rawio"),
            CapUsernsPermissions::SysChroot => write!(f, "sys_chroot"),
            CapUsernsPermissions::SysPtrace => write!(f, "sys_ptrace"),
            CapUsernsPermissions::SysPacct => write!(f, "sys_pacct"),
            CapUsernsPermissions::SysAdmin => write!(f, "sys_admin"),
            CapUsernsPermissions::SysBoot => write!(f, "sys_boot"),
            CapUsernsPermissions::SysNice => write!(f, "sys_nice"),
            CapUsernsPermissions::SysResource => write!(f, "sys_resource"),
            CapUsernsPermissions::SysTime => write!(f, "sys_time"),
            CapUsernsPermissions::SysTtyConfig => write!(f, "sys_tty_config"),
            CapUsernsPermissions::Mknod => write!(f, "mknod"),
            CapUsernsPermissions::Lease => write!(f, "lease"),
            CapUsernsPermissions::AuditWrite => write!(f, "audit_write"),
            CapUsernsPermissions::AuditControl => write!(f, "audit_control"),
            CapUsernsPermissions::SetFcap => write!(f, "setfcap"),
        }
    }
}

impl PermissionSet for CapUsernsPermissions {
    const CLASS: ObjectClass = ObjectClass::CapUserns;
}
