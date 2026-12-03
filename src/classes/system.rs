use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `system` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SystemPermissions {
    IpcInfo,
    SyslogRead,
    SyslogMod,
    SyslogConsole,
    ModuleRequest,
    ModuleLoad,
    FirmwareLoad,
    KexecImageLoad,
    KexecInitramfsLoad,
    PolicyLoad,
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
