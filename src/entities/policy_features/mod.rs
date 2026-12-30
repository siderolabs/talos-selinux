// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Policy features: opt-in policy that grants access the base policy does
//! not, such as letting Kubernetes pods reach devices on the system.
//!
//! Each one's statements are in a module of their own.

use serde::{Deserialize, Serialize};
use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, conditional::Conditional, policy::EntityPolicy},
    object::PolicyObject,
};

use self::PolicyFeatureEntityDefinition as Def;

mod cdi;
mod cni;
mod kvm;
mod neuron;
mod nvidia_gpu;
mod tpm;

/// An optional feature of the policy, granting access the base policy does not.
/// Each variant is prefixed with what it grants access to, such as `Pod` for
/// Kubernetes pods.
///
/// The statements each one contributes are declared in its own module.
///
/// In a config manifest, each is named by its variant in kebab-case, such as
/// `pod-nvidia-gpu-access`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, EnumIter, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::enum_variant_names)]
pub(crate) enum PolicyFeatureEntity {
    /// Access to the NVIDIA GPU device nodes.
    PodNvidiaGpuAccess,
    /// Access to the AWS Neuron device nodes.
    PodNeuronAccess,
    /// What CNI plugins need to set up the node's networking, while the
    /// `pod_cni` boolean is on.
    PodCni,
    /// Access to the KVM device node.
    PodKvmAccess,
    /// Access to the TPM device nodes.
    PodTpmAccess,
    /// Writing the node's CDI specs, while the `pod_cdi` boolean is on.
    PodCdi,
}

/// The policy a policy feature contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyFeatureEntityDefinition {
    entity: PolicyFeatureEntity,
    policy: EntityPolicy,
    conditionals: Vec<Conditional>,
}

impl CompileCILRules for PolicyFeatureEntityDefinition {
    /// The statements this policy feature contributes.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = self.policy.rules();
        rules.extend(self.conditionals.iter().flat_map(CompileCILRules::rules));
        rules
    }
}

impl PolicyObject for PolicyFeatureEntity {
    type Definition = PolicyFeatureEntityDefinition;

    /// The statements this policy feature contributes.
    fn definition(self) -> Def {
        let entity: &dyn Entity = match self {
            PolicyFeatureEntity::PodNvidiaGpuAccess => &nvidia_gpu::NvidiaGpu,
            PolicyFeatureEntity::PodNeuronAccess => &neuron::Neuron,
            PolicyFeatureEntity::PodCni => &cni::Cni,
            PolicyFeatureEntity::PodKvmAccess => &kvm::Kvm,
            PolicyFeatureEntity::PodTpmAccess => &tpm::Tpm,
            PolicyFeatureEntity::PodCdi => &cdi::Cdi,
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

    /// Every feature builds, without tripping a statement's assertions, and
    /// grants something.
    #[test]
    fn every_feature_contributes_rules() {
        for feature in PolicyFeatureEntity::iter() {
            assert!(
                !feature.definition().rules().is_empty(),
                "{feature:?} contributes no rules"
            );
        }
    }
}
