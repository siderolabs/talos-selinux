// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite domains: named sets of domains, emitted as CIL type attributes.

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
    /// Every process domain.
    AnyProcessDomain,
    /// The kernel, the initramfs, machined and the services machined starts.
    System,
    /// Services started by machined.
    Service,
    /// Containers run by the system containerd.
    SystemContainer,
    /// Containers run by the CRI containerd.
    Pod,
    /// Both containerd instances.
    Containerd,
    /// Domains that mount the system overlayfs.
    OverlayMounter,
    /// Domains exempt from MCS category checks.
    McsExempt,
}

impl CompositeDomain {
    /// The domains this composite contains.
    pub(crate) fn domains(&self) -> HashSet<Domain> {
        self.definition().domains().clone()
    }
}

impl Display for CompositeDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompositeDomain::AnyProcessDomain => write!(f, "any_p"),
            CompositeDomain::System => write!(f, "system_p"),
            CompositeDomain::Service => write!(f, "service_p"),
            CompositeDomain::SystemContainer => write!(f, "system_container_p"),
            CompositeDomain::Pod => write!(f, "pod_p"),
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
    /// The domains this composite contains.
    pub(crate) fn domains(&self) -> &HashSet<Domain> {
        &self.domains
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
        match self {
            CompositeDomain::AnyProcessDomain => CompositeDomainDefinition {
                composite: self,
                domains: Domain::iter()
                    .filter(|domain| domain.definition().is_process())
                    .collect(),
            },
            CompositeDomain::System => CompositeDomainDefinition {
                composite: self,
                domains: [Domain::Kernel, Domain::Initramfs, Domain::Init]
                    .into_iter()
                    .chain(CompositeDomain::Service.definition().domains)
                    .collect(),
            },
            CompositeDomain::Service => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([
                    Domain::Udev,
                    Domain::SystemContainerd,
                    Domain::PodCRIContainerd,
                    Domain::Dashboard,
                    Domain::Sandboxd,
                    Domain::UsermodeHelper,
                    Domain::UnconfinedService,
                ]),
            },
            CompositeDomain::SystemContainer => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([
                    Domain::Apid,
                    Domain::Trustd,
                    Domain::Installer,
                    Domain::Debug,
                    Domain::UnconfinedContainer,
                    Domain::Svirt,
                    Domain::SvirtTcg,
                ]),
            },
            CompositeDomain::Pod => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([
                    Domain::Etcd,
                    Domain::Kubelet,
                    Domain::Pod,
                    Domain::PodPrivileged,
                    Domain::Taloscontainer,
                    Domain::TaloscontainerMachined,
                ]),
            },
            CompositeDomain::Containerd => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([Domain::SystemContainerd, Domain::PodCRIContainerd]),
            },
            CompositeDomain::OverlayMounter => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([Domain::Initramfs, Domain::Init]),
            },
            CompositeDomain::McsExempt => CompositeDomainDefinition {
                composite: self,
                domains: HashSet::from([
                    Domain::Init,
                    Domain::PodCRIContainerd,
                    Domain::Kubelet,
                    Domain::PodPrivileged,
                ]),
            },
        }
    }
}
