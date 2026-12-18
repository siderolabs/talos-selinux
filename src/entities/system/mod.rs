// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The services that ship with Talos.
//!
//! Each one's policy is in a module of their own. Where Talos grants a
//! classmap (`fs_classes`), these grant a subset of its permissions, on the
//! classes noted, until classmaps are modelled.
//!
//! A transition is declared by the service that starts the process, mostly
//! machined, not by the service entered: its [`exec`](EntityPolicy::exec)
//! rule, and what it needs on that process (`process` control,
//! `nosuid_transition`) in [`processes`](EntityPolicy::processes).

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, policy::EntityPolicy, statement::EntityStatement as ES},
    object::PolicyObject,
};

use self::SystemEntityDefinition as Def;

mod apid;
mod cri_containerd;
mod dashboard;
mod debug_container;
mod installer;
mod kernel;
mod kubelet;
mod machined;
mod pod_containerd;
mod pods;
mod sandboxd;
mod selinux;
mod system_containerd;
mod talos_containers;
mod trustd;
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
    /// apid, the Talos API server.
    Apid,
    /// trustd, which issues certificates to other nodes.
    Trustd,
    /// The Talos installer.
    Installer,
    /// The `talosctl debug` container.
    DebugContainer,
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
    fn definition(self) -> Def {
        let policy: EntityPolicy = match self {
            SystemEntity::Kernel => kernel::Kernel.policy(),
            SystemEntity::Machined => machined::Machined.policy(),
            SystemEntity::Udev => udev::Udev.policy(),
            SystemEntity::SystemContainerd => system_containerd::SystemContainerd.policy(),
            SystemEntity::PodCRIContainerd => pod_containerd::PodCRIContainerd.policy(),
            SystemEntity::Apid => apid::Apid.policy(),
            SystemEntity::Trustd => trustd::Trustd.policy(),
            SystemEntity::Installer => installer::Installer.policy(),
            SystemEntity::DebugContainer => debug_container::DebugContainer.policy(),
            SystemEntity::Cri => cri_containerd::CriContainerd.policy(),
            SystemEntity::Kubelet => kubelet::Kubelet.policy(),
            SystemEntity::Pods => pods::Pods.policy(),
            SystemEntity::TalosContainers => talos_containers::TalosContainers.policy(),
            SystemEntity::Dashboard => dashboard::Dashboard.policy(),
            SystemEntity::Sandboxd => sandboxd::Sandboxd.policy(),
            SystemEntity::UsermodeHelper => usermode_helper::UsermodeHelper.policy(),
            SystemEntity::Virt => virt::Virt.policy(),
            SystemEntity::Selinux => selinux::Selinux.policy(),
        };
        let statements = policy.statements();

        // A service that starts several domains is granted the same rules
        // more than once, e.g. `process setexec` for each `Requested` exec.
        // Keep the first of each.
        let mut unique = Vec::with_capacity(statements.len());
        for statement in statements {
            if !unique.contains(&statement) {
                unique.push(statement);
            }
        }

        Def {
            entity: self,
            statements: unique,
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every service's definition builds without panicking.
    #[test]
    fn every_service_builds() {
        for entity in SystemEntity::iter() {
            entity.definition();
        }
    }

    /// Every service's definition compiles to CIL without panicking.
    #[test]
    fn every_service_compiles() {
        for entity in SystemEntity::iter() {
            entity.definition().rules();
        }
    }
}
