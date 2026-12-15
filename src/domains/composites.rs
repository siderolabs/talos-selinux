// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite domains: named sets of domains, emitted as CIL type attributes.
//!
//! Each composite lists every domain it holds; none is built from another, so
//! the set a rule covers can be read off its composite alone. Most of them
//! follow process lineage, each a superset of the ones under it:
//!
//! ```text
//! any_p
//! ├── host_p                  not in a container
//! │   ├── service_p           started by machined
//! │   └── sandbox_p           started by sandboxd
//! └── container_p             started by a containerd
//!     ├── system_container_p  started by the system containerd
//!     │   ├── extension_p     extension services
//!     │   └── svirt_p         virtual machines
//!     └── cri_container_p     started by the CRI containerd
//!         ├── talos_cri_p     etcd and the kubelet
//!         ├── pod_p           Kubernetes pods
//!         └── taloscontainer_p `ContainerConfig` containers
//! ```
//!
//! The rest group domains by what they do, across the tree.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain,
    object::PolicyObject,
};

/// A named set of domains, emitted as a type attribute in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CompositeDomain {
    /// Every process domain: the root of the lineage tree.
    AnyProcessDomain,
    /// Processes outside any container: the kernel, the initramfs, machined,
    /// and the services machined and sandboxd start.
    Host,
    /// Services started by machined.
    Service,
    /// Processes sandboxd starts in the sandbox namespace.
    Sandbox,
    /// Containers run by either containerd.
    Container,
    /// Containers run by the system containerd.
    SystemContainer,
    /// Services shipped by system extensions, run by the system containerd.
    Extension,
    /// libvirt/qemu virtual machines.
    Svirt,
    /// Containers run by the CRI containerd.
    CriContainer,
    /// The Talos services run by the CRI containerd: etcd and the kubelet.
    TalosCri,
    /// Kubernetes pods, which the kubelet asks the CRI containerd for.
    Pod,
    /// `ContainerConfig` containers, run by the CRI containerd.
    Taloscontainer,

    // Across the tree.
    /// Both containerd instances.
    Containerd,
    /// Domains that mount the system overlayfs.
    OverlayMounter,
    /// Domains exempt from MCS category checks.
    McsExempt,
}

impl Display for CompositeDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompositeDomain::AnyProcessDomain => write!(f, "any_p"),
            CompositeDomain::Host => write!(f, "host_p"),
            CompositeDomain::Service => write!(f, "service_p"),
            CompositeDomain::Sandbox => write!(f, "sandbox_p"),
            CompositeDomain::Container => write!(f, "container_p"),
            CompositeDomain::SystemContainer => write!(f, "system_container_p"),
            CompositeDomain::Extension => write!(f, "extension_p"),
            CompositeDomain::Svirt => write!(f, "svirt_p"),
            CompositeDomain::CriContainer => write!(f, "cri_container_p"),
            CompositeDomain::TalosCri => write!(f, "talos_cri_p"),
            CompositeDomain::Pod => write!(f, "pod_p"),
            CompositeDomain::Taloscontainer => write!(f, "taloscontainer_p"),
            CompositeDomain::Containerd => write!(f, "containerd_p"),
            CompositeDomain::OverlayMounter => write!(f, "overlay_mounter_p"),
            CompositeDomain::McsExempt => write!(f, "mcs_exempt_p"),
        }
    }
}

/// The domains a composite domain contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositeDomainDefinition {
    composite: CompositeDomain,
    domains: HashSet<Domain>,
}

impl CompositeDomainDefinition {
    /// A composite holding `domains`.
    fn new(
        composite: CompositeDomain,
        domains: impl IntoIterator<Item = Domain>,
    ) -> CompositeDomainDefinition {
        CompositeDomainDefinition {
            composite,
            domains: domains.into_iter().collect(),
        }
    }
}

impl CompileCILRules for CompositeDomainDefinition {
    /// The statements that declare this composite's type attribute and its members.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::TypeAttribute {
            attribute: self.composite,
        }];

        if !self.domains.is_empty() {
            rules.push(CILStatement::TypeAttributeSet {
                attribute: self.composite,
                domains: Domain::iter()
                    .filter(|domain| self.domains.contains(domain))
                    .collect(),
            });
        }

        rules
    }
}

impl PolicyObject for CompositeDomain {
    type Definition = CompositeDomainDefinition;

    /// The domains this composite contains.
    fn definition(self) -> CompositeDomainDefinition {
        use CompositeDomainDefinition as Def;

        match self {
            CompositeDomain::AnyProcessDomain => Def::new(
                self,
                Domain::iter().filter(|domain| domain.definition().is_process()),
            ),
            CompositeDomain::Host => Def::new(
                self,
                [
                    Domain::Kernel,
                    Domain::Initramfs,
                    Domain::Init,
                    Domain::Udev,
                    Domain::Dashboard,
                    Domain::SystemContainerd,
                    Domain::Sandboxd,
                    Domain::UsermodeHelper,
                    Domain::UnconfinedService,
                    Domain::PodCRIContainerd,
                ],
            ),
            CompositeDomain::Service => Def::new(
                self,
                [
                    Domain::Udev,
                    Domain::Dashboard,
                    Domain::SystemContainerd,
                    Domain::Sandboxd,
                    // TODO: the kernel spawns these, not machined; machined
                    // only serves them.
                    Domain::UsermodeHelper,
                    Domain::UnconfinedService,
                ],
            ),
            CompositeDomain::Sandbox => Def::new(self, [Domain::PodCRIContainerd]),
            CompositeDomain::Container => Def::new(
                self,
                [
                    Domain::Apid,
                    Domain::Trustd,
                    Domain::Installer,
                    Domain::Debug,
                    Domain::UnconfinedContainer,
                    Domain::Tailscaled,
                    Domain::Cloudflared,
                    Domain::Svirt,
                    Domain::SvirtTcg,
                    Domain::Etcd,
                    Domain::Kubelet,
                    Domain::Pod,
                    Domain::PodPrivileged,
                    Domain::Taloscontainer,
                    Domain::TaloscontainerMachined,
                ],
            ),
            CompositeDomain::SystemContainer => Def::new(
                self,
                [
                    Domain::Apid,
                    Domain::Trustd,
                    Domain::Installer,
                    Domain::Debug,
                    Domain::UnconfinedContainer,
                    Domain::Tailscaled,
                    Domain::Cloudflared,
                    Domain::Svirt,
                    Domain::SvirtTcg,
                ],
            ),
            CompositeDomain::Extension => Def::new(self, [Domain::Tailscaled, Domain::Cloudflared]),
            CompositeDomain::Svirt => Def::new(self, [Domain::Svirt, Domain::SvirtTcg]),
            CompositeDomain::CriContainer => Def::new(
                self,
                [
                    Domain::Etcd,
                    Domain::Kubelet,
                    Domain::Pod,
                    Domain::PodPrivileged,
                    Domain::Taloscontainer,
                    Domain::TaloscontainerMachined,
                ],
            ),
            CompositeDomain::TalosCri => Def::new(self, [Domain::Etcd, Domain::Kubelet]),
            CompositeDomain::Pod => Def::new(self, [Domain::Pod, Domain::PodPrivileged]),
            CompositeDomain::Taloscontainer => Def::new(
                self,
                [Domain::Taloscontainer, Domain::TaloscontainerMachined],
            ),
            CompositeDomain::Containerd => {
                Def::new(self, [Domain::SystemContainerd, Domain::PodCRIContainerd])
            }
            CompositeDomain::OverlayMounter => Def::new(self, [Domain::Initramfs, Domain::Init]),
            CompositeDomain::McsExempt => Def::new(
                self,
                [
                    Domain::Init,
                    Domain::PodCRIContainerd,
                    Domain::Kubelet,
                    Domain::PodPrivileged,
                ],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every process is on the host or in a container, and none is both.
    #[test]
    fn host_and_container_split_any_p() {
        let host = CompositeDomain::Host.definition().domains;
        let container = CompositeDomain::Container.definition().domains;

        assert!(host.is_disjoint(&container));
        assert_eq!(
            host.union(&container).copied().collect::<HashSet<_>>(),
            CompositeDomain::AnyProcessDomain.definition().domains
        );
    }
}
