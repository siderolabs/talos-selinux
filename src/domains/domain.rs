use std::{collections::HashSet, fmt::Display};

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules, Target},
    classes::{
        PermissionSet, capability::CapabilityPermissions, capability2::Capability2Permissions,
    },
    features::capabilities::Capabilities,
};

/// Enumeration of the domains in Talos SELinux policy.
/// A process domain in the Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Domain {
    // Core system domains.
    /// Kernel threads.
    Kernel,
    /// The initramfs init, before switching root into the real rootfs.
    Initramfs,
    /// machined, which runs as PID 1 (`/usr/bin/init`).
    Init,

    // Services started by machined.
    /// udevd.
    Udev,
    /// The system containerd, which runs Talos's own system containers.
    SysContainerd,
    /// The CRI containerd, which runs Kubernetes pods.
    PodContainerd,
    /// The Talos dashboard on the console.
    Dashboard,
    /// PID 1 of the sandbox namespace, which launches the CRI, kubelet and pods.
    Sandboxd,
    /// Usermode helpers the kernel spawns (modprobe, poweroff), served by machined.
    UsermodeHelper,
    /// A service machined started without a proper labsel; should not occur.
    UnconfinedService,

    // Containers run by the system containerd.
    /// apid, the Talos API server.
    Apid,
    /// trustd, which issues certificates to other nodes.
    Trustd,
    /// The Talos installer.
    Installer,
    /// The `talosctl debug` container.
    Debug,
    /// A system container without its own domain, typically an extension service.
    UnconfinedContainer,
    /// A libvirt/qemu virtual machine running with KVM.
    Svirt,
    /// A libvirt/qemu virtual machine running with TCG emulation.
    SvirtTcg,

    // Containers run by the CRI containerd.
    /// etcd.
    Etcd,
    /// The kubelet.
    Kubelet,
    /// A regular Kubernetes pod.
    Pod,
    /// A privileged Kubernetes pod.
    PodPrivileged,
    /// A container declared via `ContainerConfig`.
    Taloscontainer,
    /// A `ContainerConfig` container that asked for machined access.
    TaloscontainerMachined,
}

impl Display for Domain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Domain::Kernel => write!(f, "kernel_t"),
            Domain::Initramfs => write!(f, "initramfs_t"),
            Domain::Init => write!(f, "init_t"),
            Domain::Udev => write!(f, "udev_t"),
            Domain::SysContainerd => write!(f, "sys_containerd_t"),
            Domain::PodContainerd => write!(f, "pod_containerd_t"),
            Domain::Dashboard => write!(f, "dashboard_t"),
            Domain::Sandboxd => write!(f, "sandboxd_t"),
            Domain::UsermodeHelper => write!(f, "usermode_helper_t"),
            Domain::UnconfinedService => write!(f, "unconfined_service_t"),
            Domain::Apid => write!(f, "apid_t"),
            Domain::Trustd => write!(f, "trustd_t"),
            Domain::Installer => write!(f, "installer_t"),
            Domain::Debug => write!(f, "debug_t"),
            Domain::UnconfinedContainer => write!(f, "unconfined_container_t"),
            Domain::Svirt => write!(f, "svirt_t"),
            Domain::SvirtTcg => write!(f, "svirt_tcg_t"),
            Domain::Etcd => write!(f, "etcd_t"),
            Domain::Kubelet => write!(f, "kubelet_t"),
            Domain::Pod => write!(f, "pod_t"),
            Domain::PodPrivileged => write!(f, "pod_privileged_t"),
            Domain::Taloscontainer => write!(f, "taloscontainer_t"),
            Domain::TaloscontainerMachined => write!(f, "taloscontainer_machined_t"),
        }
    }
}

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

/// Everything a domain is granted, as a set of features.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainDefinition {
    pub(super) domain: Domain,
    pub(super) capabilities: Capabilities,
}

impl CompileCILRules for DomainDefinition {
    /// The statements that declare this definition's domain and grant it its features.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::Type {
            domain: self.domain,
        }];

        // Capabilities, as self rules.
        let capabilities = &self.capabilities;
        rules.extend(CILStatement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability,
        ));
        // if capabilities.userns {
        //     rules.extend(CILStatement::allow_as(
        //         self.domain,
        //         Target::SelfDomain,
        //         ObjectClass::CapUserns,
        //         &capabilities.capability,
        //     ));
        // }
        rules.extend(CILStatement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability2,
        ));
        // if capabilities.userns {
        //     rules.extend(CILStatement::allow_as(
        //         self.domain,
        //         Target::SelfDomain,
        //         ObjectClass::Cap2Userns,
        //         &capabilities.capability2,
        //     ));
        // }

        rules
    }
}
