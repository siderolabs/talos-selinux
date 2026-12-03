//! What each domain is granted.

use std::collections::HashSet;

use crate::{
    classes::{
        PermissionSet, capability::CapabilityPermissions, capability2::Capability2Permissions,
    },
    domains::{Domain, DomainDefinition},
    features::capabilities::Capabilities,
};

impl Domain {
    /// The features granted to this domain.
    pub(crate) fn definition(self) -> DomainDefinition {
        match self {
            Domain::Kernel => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Initramfs => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Init => DomainDefinition {
                domain: self,
                // machined also reboots, kexecs, loads modules and reads the kernel log.
                capabilities: Capabilities {
                    capability: CapabilityPermissions::into_set(),
                    capability2: HashSet::from([
                        Capability2Permissions::Syslog,
                        Capability2Permissions::WakeAlarm,
                        Capability2Permissions::BlockSuspend,
                        Capability2Permissions::AuditRead,
                        Capability2Permissions::Perfmon,
                        Capability2Permissions::Bpf,
                        Capability2Permissions::CheckpointRestore,
                    ]),
                    userns: true,
                },
            },
            Domain::Udev => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::SysContainerd => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::PodContainerd => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Dashboard => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Sandboxd => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::UsermodeHelper => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::UnconfinedService => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Apid => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Trustd => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Installer => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Debug => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::UnconfinedContainer => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Svirt => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::SvirtTcg => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Etcd => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Kubelet => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Pod => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::PodPrivileged => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::Taloscontainer => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
            Domain::TaloscontainerMachined => DomainDefinition {
                domain: self,
                capabilities: default_capabilities(),
            },
        }
    }
}

/// What Talos grants every process today (`common/processes.cil`): every
/// capability but `sys_boot`, `sys_module`, `mac_override`, `mac_admin` and
/// `syslog`, in user namespaces too.
fn default_capabilities() -> Capabilities {
    Capabilities {
        capability: HashSet::from([
            CapabilityPermissions::Chown,
            CapabilityPermissions::DacOverride,
            CapabilityPermissions::DacReadSearch,
            CapabilityPermissions::Fowner,
            CapabilityPermissions::Fsetid,
            CapabilityPermissions::Kill,
            CapabilityPermissions::SetGid,
            CapabilityPermissions::SetUid,
            CapabilityPermissions::SetPcap,
            CapabilityPermissions::LinuxImmutable,
            CapabilityPermissions::NetBindService,
            CapabilityPermissions::NetBroadcast,
            CapabilityPermissions::NetAdmin,
            CapabilityPermissions::NetRaw,
            CapabilityPermissions::IpcLock,
            CapabilityPermissions::IpcOwner,
            CapabilityPermissions::SysRawIo,
            CapabilityPermissions::SysChroot,
            CapabilityPermissions::SysPtrace,
            CapabilityPermissions::SysPacct,
            CapabilityPermissions::SysAdmin,
            CapabilityPermissions::SysNice,
            CapabilityPermissions::SysResource,
            CapabilityPermissions::SysTime,
            CapabilityPermissions::SysTtyConfig,
            CapabilityPermissions::Mknod,
            CapabilityPermissions::Lease,
            CapabilityPermissions::AuditWrite,
            CapabilityPermissions::AuditControl,
            CapabilityPermissions::SetFcap,
        ]),
        capability2: HashSet::from([
            Capability2Permissions::WakeAlarm,
            Capability2Permissions::BlockSuspend,
            Capability2Permissions::AuditRead,
            Capability2Permissions::Perfmon,
            Capability2Permissions::Bpf,
            Capability2Permissions::CheckpointRestore,
        ]),
        userns: true,
    }
}
