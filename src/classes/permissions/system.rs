// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `system` object class.
///
/// Covers system-wide operations with no object of their own: System V IPC information queries,
/// the kernel log (`syslog(2)`, `/proc/kmsg`), requesting module autoloads, and loading things
/// into the kernel (modules, firmware, kexec images, policy, X.509 certificates). Most checks
/// target the `kernel` initial SID; the loading checks target the label of the file being loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SystemPermissions {
    /// Read system-wide System V IPC information (`IPC_INFO`, `MSG_INFO`, `SEM_INFO`, `SHM_INFO`).
    IpcInfo,
    /// Read the kernel log buffer (`syslog(2)` read actions, `dmesg`).
    SyslogRead,
    /// Clear the kernel log buffer (`syslog(2)` clear actions).
    SyslogMod,
    /// Change console logging: turn it on or off and set its level (`syslog(2)` console actions).
    SyslogConsole,
    /// Ask the kernel to load a module on demand (`request_module()`).
    ModuleRequest,
    /// Load a kernel module (`init_module(2)`, `finit_module(2)`); the target is the module file's type.
    ModuleLoad,
    /// Load firmware; the target is the firmware file's type.
    FirmwareLoad,
    /// Load a kexec kernel image (`kexec_file_load(2)`); the target is the image file's type.
    KexecImageLoad,
    /// Load a kexec initramfs (`kexec_file_load(2)`); the target is the initramfs file's type.
    KexecInitramfsLoad,
    /// Load an IMA policy from a file; the target is the policy file's type.
    PolicyLoad,
    /// Load an X.509 certificate file into a kernel keyring; the target is the certificate file's type.
    X509CertificateLoad,
}

impl Display for SystemPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SystemPermissions::IpcInfo => write!(f, "ipc_info"),
            SystemPermissions::SyslogRead => write!(f, "syslog_read"),
            SystemPermissions::SyslogMod => write!(f, "syslog_mod"),
            SystemPermissions::SyslogConsole => write!(f, "syslog_console"),
            SystemPermissions::ModuleRequest => write!(f, "module_request"),
            SystemPermissions::ModuleLoad => write!(f, "module_load"),
            SystemPermissions::FirmwareLoad => write!(f, "firmware_load"),
            SystemPermissions::KexecImageLoad => write!(f, "kexec_image_load"),
            SystemPermissions::KexecInitramfsLoad => write!(f, "kexec_initramfs_load"),
            SystemPermissions::PolicyLoad => write!(f, "policy_load"),
            SystemPermissions::X509CertificateLoad => write!(f, "x509_certificate_load"),
        }
    }
}

impl PermissionSet for SystemPermissions {
    const CLASS: ObjectClass = ObjectClass::System;
}
