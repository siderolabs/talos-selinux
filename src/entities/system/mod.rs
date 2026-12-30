// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The services that ship with Talos.
//!
//! Each one's policy is in a module of their own.
//!
//! A transition is declared by the service that starts the process, mostly
//! machined, not by the service entered: its [`exec`](EntityPolicy::exec)
//! rule, and what it needs on that process (`process` control,
//! `nosuid_transition`) in [`processes`](EntityPolicy::processes).

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, conditional::Conditional, policy::EntityPolicy},
    object::PolicyObject,
};

use self::SystemEntityDefinition as Def;

mod apid;
mod cri_containerd;
mod dashboard;
mod debug_container;
mod etcd;
mod initramfs;
mod installer;
mod kernel;
mod kube_apiserver;
mod kube_controller_manager;
mod kube_scheduler;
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
    /// The initramfs init, before it switches root.
    Initramfs,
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
    /// The CRI containerd, and what it needs to start the kubelet.
    Cri,
    /// etcd.
    Etcd,
    /// The kubelet.
    Kubelet,
    /// kube-apiserver.
    KubeApiserver,
    /// kube-controller-manager.
    KubeControllerManager,
    /// kube-scheduler.
    KubeScheduler,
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

/// The policy a system service contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemEntityDefinition {
    entity: SystemEntity,
    policy: EntityPolicy,
    conditionals: Vec<Conditional>,
}

impl CompileCILRules for SystemEntityDefinition {
    /// The statements this service contributes.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = self.policy.rules();
        rules.extend(self.conditionals.iter().flat_map(CompileCILRules::rules));
        rules
    }
}

impl PolicyObject for SystemEntity {
    type Definition = SystemEntityDefinition;

    /// The policy this service contributes.
    fn definition(self) -> Def {
        let entity: &dyn Entity = match self {
            SystemEntity::Kernel => &kernel::Kernel,
            SystemEntity::Initramfs => &initramfs::Initramfs,
            SystemEntity::Machined => &machined::Machined,
            SystemEntity::Udev => &udev::Udev,
            SystemEntity::SystemContainerd => &system_containerd::SystemContainerd,
            SystemEntity::PodCRIContainerd => &pod_containerd::PodCRIContainerd,
            SystemEntity::Apid => &apid::Apid,
            SystemEntity::Trustd => &trustd::Trustd,
            SystemEntity::Installer => &installer::Installer,
            SystemEntity::DebugContainer => &debug_container::DebugContainer,
            SystemEntity::Cri => &cri_containerd::CriContainerd,
            SystemEntity::Etcd => &etcd::Etcd,
            SystemEntity::Kubelet => &kubelet::Kubelet,
            SystemEntity::KubeApiserver => &kube_apiserver::KubeApiserver,
            SystemEntity::KubeControllerManager => &kube_controller_manager::KubeControllerManager,
            SystemEntity::KubeScheduler => &kube_scheduler::KubeScheduler,
            SystemEntity::Pods => &pods::Pods,
            SystemEntity::TalosContainers => &talos_containers::TalosContainers,
            SystemEntity::Dashboard => &dashboard::Dashboard,
            SystemEntity::Sandboxd => &sandboxd::Sandboxd,
            SystemEntity::UsermodeHelper => &usermode_helper::UsermodeHelper,
            SystemEntity::Virt => &virt::Virt,
            SystemEntity::Selinux => &selinux::Selinux,
        };

        Def {
            entity: self,
            policy: entity.policy(),
            conditionals: entity.conditionals(),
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
