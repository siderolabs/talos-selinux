//! The services that ship with Talos.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::statement::EntityStatement,
};

/// A service that ships with Talos.
///
/// The statements each one contributes are declared in [`SystemEntity::definition`].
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

/// The statements a system service contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemEntityDefinition {
    entity: SystemEntity,
    statements: Vec<EntityStatement>,
}

impl SystemEntityDefinition {
    /// The service this definition belongs to.
    pub(crate) fn entity(&self) -> SystemEntity {
        self.entity
    }
}

impl CompileCILRules for SystemEntityDefinition {
    /// The statements this service contributes.
    fn rules(&self) -> Vec<CILStatement> {
        self.statements
            .iter()
            .flat_map(CompileCILRules::rules)
            .collect()
    }
}

impl SystemEntity {
    /// The statements this service contributes.
    pub(crate) fn definition(self) -> SystemEntityDefinition {
        match self {
            SystemEntity::Machined => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Udev => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::SystemContainerd => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::SystemContainers => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Cri => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Kubelet => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Pods => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::TalosContainers => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Dashboard => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Sandboxd => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::UsermodeHelper => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Virt => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Selinux => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
        }
    }
}
