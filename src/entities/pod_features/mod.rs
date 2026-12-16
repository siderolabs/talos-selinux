// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Pod features: opt-in policy that lets Kubernetes pods reach things on the
//! system they otherwise could not.
//!
//! Each one's statements are in a module of their own.

use serde::{Deserialize, Serialize};
use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, statement::EntityStatement as ES},
    object::PolicyObject,
};

use self::PodFeatureEntityDefinition as Def;

mod cni;
mod kvm;
mod neuron;
mod nvidia_gpu;
mod tpm;

/// A feature that grants Kubernetes pods access to something on the system.
///
/// The statements each one contributes are declared in its own module.
///
/// In a config manifest, each is named by its variant in kebab-case, such as
/// `nvidia-gpu`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, EnumIter, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PodFeatureEntity {
    /// Access to the NVIDIA GPU device nodes.
    NvidiaGpu,
    /// Access to the AWS Neuron device nodes.
    Neuron,
    /// What CNI plugins need to set up the node's networking, while the
    /// `pod_cni` boolean is on.
    Cni,
    /// Access to the KVM device node.
    Kvm,
    /// Access to the TPM device nodes.
    Tpm,
}

/// The statements a pod feature contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PodFeatureEntityDefinition {
    entity: PodFeatureEntity,
    statements: Vec<ES>,
}

impl CompileCILRules for PodFeatureEntityDefinition {
    /// The statements this pod feature contributes.
    fn rules(&self) -> Vec<CILStatement> {
        self.statements
            .iter()
            .flat_map(CompileCILRules::rules)
            .collect()
    }
}

impl PolicyObject for PodFeatureEntity {
    type Definition = PodFeatureEntityDefinition;

    /// The statements this pod feature contributes.
    fn definition(self) -> Def {
        let statements = match self {
            PodFeatureEntity::NvidiaGpu => nvidia_gpu::NvidiaGpu.statements(),
            PodFeatureEntity::Neuron => neuron::Neuron.statements(),
            PodFeatureEntity::Cni => cni::Cni.statements(),
            PodFeatureEntity::Kvm => kvm::Kvm.statements(),
            PodFeatureEntity::Tpm => tpm::Tpm.statements(),
        };

        Def {
            entity: self,
            statements,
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
        for feature in PodFeatureEntity::iter() {
            assert!(
                !feature.definition().rules().is_empty(),
                "{feature:?} contributes no rules"
            );
        }
    }
}
