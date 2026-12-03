use std::fmt::Display;

use strum::EnumIter;

use crate::{
    classes::ObjectClass,
    features::capabilities::Capabilities,
    rules::{Statement, Target},
};

mod definitions;

/// A process domain in the Talos SELinux policy.
///
/// What each domain is granted is declared in `definitions.rs`. The `Display`
/// impl yields the type name exactly as it appears in CIL.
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
    /// A service machined started without a proper label; should not occur.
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

/// Everything a domain is granted, as a set of features.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainDefinition {
    domain: Domain,
    capabilities: Capabilities,
}

impl DomainDefinition {
    /// The rules that grant this definition to `domain`.
    pub(crate) fn rules(&self) -> Vec<Statement> {
        let mut rules = Vec::new();

        // Capabilities, as self rules.
        let capabilities = &self.capabilities;
        rules.extend(Statement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability,
        ));
        if capabilities.userns {
            rules.extend(Statement::allow_as(
                self.domain,
                Target::SelfDomain,
                ObjectClass::CapUserns,
                &capabilities.capability,
            ));
        }
        rules.extend(Statement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability2,
        ));
        if capabilities.userns {
            rules.extend(Statement::allow_as(
                self.domain,
                Target::SelfDomain,
                ObjectClass::Cap2Userns,
                &capabilities.capability2,
            ));
        }

        rules
    }
}
