//! The services that ship with Talos.

use strum::EnumIter;

use crate::cil::{CILStatement, CompileCILRules};

/// A service that ships with Talos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SystemEntity {
    /// machined, PID 1.
    Machined,
    /// udevd.
    Udev,
    /// The system containerd.
    SystemContainerd,
    /// apid, trustd, the installer and the debug container.
    SystemContainers,
    /// The CRI containerd, etcd and the Kubernetes control plane files.
    Cri,
    /// The kubelet.
    Kubelet,
    /// Kubernetes pods.
    Pods,
    /// `ContainerConfig` containers.
    TalosContainers,
    /// The console dashboard.
    Dashboard,
    /// The sandbox namespace launcher.
    Sandboxd,
    /// Kernel usermode helpers.
    UsermodeHelper,
    /// libvirt/qemu virtual machines.
    Virt,
    /// Access to the SELinux policy itself.
    Selinux,
}

impl CompileCILRules for SystemEntity {
    fn rules(&self) -> Vec<CILStatement> {
        match self {
            SystemEntity::Machined => vec![],
            SystemEntity::Udev => vec![],
            SystemEntity::SystemContainerd => vec![],
            SystemEntity::SystemContainers => vec![],
            SystemEntity::Cri => vec![],
            SystemEntity::Kubelet => vec![],
            SystemEntity::Pods => vec![],
            SystemEntity::TalosContainers => vec![],
            SystemEntity::Dashboard => vec![],
            SystemEntity::Sandboxd => vec![],
            SystemEntity::UsermodeHelper => vec![],
            SystemEntity::Virt => vec![],
            SystemEntity::Selinux => vec![],
        }
    }
}
