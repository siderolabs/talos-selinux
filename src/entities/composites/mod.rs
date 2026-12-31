// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite entities: rules that apply to every domain of a composite
//! domain, such as what every process (`any_p`) or every pod (`pod_p`) may
//! do.
//!
//! Each composite entity's rules take its composite domain as their
//! source, and are declared in a module of their own. Rules for a single
//! domain belong to that domain's own entity instead.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, conditional::Conditional, policy::EntityPolicy},
    object::PolicyObject,
};

use self::CompositeEntityDefinition as Def;

mod all_pods;
mod all_processes;
mod containerds;
mod host;
mod kube_control_plane;
mod workloads;

/// Rules shared by every domain of a composite domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CompositeEntity {
    /// Every process.
    AllProcesses,
    /// Every process outside a container.
    Host,
    /// Both containerds.
    Containerds,
    /// Every Kubernetes pod.
    AllPods,
    /// The Kubernetes control plane's static pods.
    KubeControlPlane,
    /// Every container that runs arbitrary programs.
    Workloads,
}

/// The policy a composite entity contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositeEntityDefinition {
    entity: CompositeEntity,
    policy: EntityPolicy,
    conditionals: Vec<Conditional>,
}

impl CompileCILRules for CompositeEntityDefinition {
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = self.policy.rules();
        rules.extend(self.conditionals.iter().flat_map(CompileCILRules::rules));
        rules
    }
}

impl PolicyObject for CompositeEntity {
    type Definition = CompositeEntityDefinition;

    /// The policy this composite entity contributes.
    fn definition(self) -> Def {
        let entity: &dyn Entity = match self {
            CompositeEntity::AllProcesses => &all_processes::AllProcesses,
            CompositeEntity::Host => &host::Host,
            CompositeEntity::Containerds => &containerds::Containerds,
            CompositeEntity::AllPods => &all_pods::AllPods,
            CompositeEntity::KubeControlPlane => &kube_control_plane::KubeControlPlane,
            CompositeEntity::Workloads => &workloads::Workloads,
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

    /// Every composite entity's definition builds without panicking.
    #[test]
    fn every_composite_entity_builds() {
        for entity in CompositeEntity::iter() {
            entity.definition();
        }
    }

    /// Every composite entity's definition compiles to CIL without
    /// panicking.
    #[test]
    fn every_composite_entity_compiles() {
        for entity in CompositeEntity::iter() {
            entity.definition().rules();
        }
    }
}
