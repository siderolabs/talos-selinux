// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The services that ship with Talos.
//!
//! Each one's statements are in a module of their own. Where Talos grants a
//! classmap (`fs_classes`), these grant a subset of its permissions, on the
//! classes noted, until classmaps are modelled.
//!
//! Every service lays its statements out in the same order:
//!
//! 1. **Execution**: what it runs, with [`exec`](ES::exec).
//!    First the binaries it runs in its own domain, then the domains it
//!    starts, each followed by what it needs on that process (`process`
//!    control, `nosuid_transition`). A transition is declared by the service
//!    that starts the process, mostly machined, not by the service entered.
//! 2. **Everything else** it does.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, statement::EntityStatement as ES},
    object::PolicyObject,
};

mod cri;
mod dashboard;
mod kernel;
mod kubelet;
mod machined;
mod pod_containerd;
mod pods;
mod sandboxd;
mod selinux;
mod system_containerd;
mod system_containers;
mod talos_containers;
mod udev;
mod usermode_helper;
mod virt;

/// A service that ships with Talos.
///
/// The statements each one contributes are declared in its own module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SystemEntity {
    /// The kernel.
    Kernel,
    /// machined, PID 1.
    Machined,
    /// udevd.
    Udev,
    /// The system containerd.
    SystemContainerd,
    /// The pod (CRI) containerd.
    PodCRIContainerd,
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
    statements: Vec<ES>,
}

impl SystemEntityDefinition {
    /// The system entity this definition belongs to.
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

impl PolicyObject for SystemEntity {
    type Definition = SystemEntityDefinition;

    /// The statements this service contributes.
    fn definition(self) -> SystemEntityDefinition {
        let statements = match self {
            SystemEntity::Kernel => kernel::Kernel.statements(),
            SystemEntity::Machined => machined::Machined.statements(),
            SystemEntity::Udev => udev::Udev.statements(),
            SystemEntity::SystemContainerd => system_containerd::SystemContainerd.statements(),
            SystemEntity::PodCRIContainerd => pod_containerd::PodCRIContainerd.statements(),
            SystemEntity::SystemContainers => system_containers::SystemContainers.statements(),
            SystemEntity::Cri => cri::Cri.statements(),
            SystemEntity::Kubelet => kubelet::Kubelet.statements(),
            SystemEntity::Pods => pods::Pods.statements(),
            SystemEntity::TalosContainers => talos_containers::TalosContainers.statements(),
            SystemEntity::Dashboard => dashboard::Dashboard.statements(),
            SystemEntity::Sandboxd => sandboxd::Sandboxd.statements(),
            SystemEntity::UsermodeHelper => usermode_helper::UsermodeHelper.statements(),
            SystemEntity::Virt => virt::Virt.statements(),
            SystemEntity::Selinux => selinux::Selinux.statements(),
        };

        // A service that starts several domains is granted the same rules
        // more than once, e.g. `process setexec` for each `Requested` exec.
        // Keep the first of each.
        let mut unique = Vec::with_capacity(statements.len());
        for statement in statements {
            if !unique.contains(&statement) {
                unique.push(statement);
            }
        }

        SystemEntityDefinition {
            entity: self,
            statements: unique,
        }
    }
}
