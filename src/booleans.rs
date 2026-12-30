// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Booleans: switches, flipped at run time, that turn the statements
//! conditioned on them on or off.

use std::fmt::Display;

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    object::PolicyObject,
};

use self::BooleanDefinition as Def;

/// A boolean in the Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum PolicyBoolean {
    /// Pods may do what CNI plugins need to set up the node's networking.
    /// Conditions the
    /// [`PodCni`](crate::entities::policy_features::PolicyFeatureEntity::PodCni)
    /// policy feature.
    PodCni,
    /// Pods may use the NVIDIA GPU device nodes. Conditions the
    /// [`PodNvidiaGpuAccess`](crate::entities::policy_features::PolicyFeatureEntity::PodNvidiaGpuAccess)
    /// policy feature.
    PodNvidiaGpu,
    /// Pods may use the AWS Neuron device nodes. Conditions the
    /// [`PodNeuronAccess`](crate::entities::policy_features::PolicyFeatureEntity::PodNeuronAccess)
    /// policy feature.
    PodNeuron,
    /// Pods may use KVM to run virtual machines. Conditions the
    /// [`PodKvmAccess`](crate::entities::policy_features::PolicyFeatureEntity::PodKvmAccess)
    /// policy feature.
    PodKvm,
    /// Pods may use the node's TPM. Conditions the
    /// [`PodTpmAccess`](crate::entities::policy_features::PolicyFeatureEntity::PodTpmAccess)
    /// policy feature.
    PodTpm,
    /// Pods may write the node's CDI specs. Conditions the
    /// [`PodCdi`](crate::entities::policy_features::PolicyFeatureEntity::PodCdi)
    /// policy feature.
    PodCdi,
}

impl Display for PolicyBoolean {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyBoolean::PodCni => write!(f, "pod_cni"),
            PolicyBoolean::PodNvidiaGpu => write!(f, "pod_nvidia_gpu"),
            PolicyBoolean::PodNeuron => write!(f, "pod_neuron"),
            PolicyBoolean::PodKvm => write!(f, "pod_kvm"),
            PolicyBoolean::PodTpm => write!(f, "pod_tpm"),
            PolicyBoolean::PodCdi => write!(f, "pod_cdi"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BooleanDefinition {
    boolean: PolicyBoolean,
    /// The state a boolean starts in.
    default: bool,
}

impl BooleanDefinition {
    /// The state this boolean starts in.
    #[allow(unused)]
    pub(crate) fn default_state(&self) -> bool {
        self.default
    }
}

impl CompileCILRules for BooleanDefinition {
    /// The statement that declares this boolean.
    fn rules(&self) -> Vec<CILStatement> {
        vec![CILStatement::Boolean {
            boolean: self.boolean,
            default: self.default,
        }]
    }
}

impl PolicyObject for PolicyBoolean {
    type Definition = BooleanDefinition;

    /// The state this boolean starts in.
    fn definition(self) -> Def {
        let default = match self {
            // On: the CNI has to come up at boot, before anyone could flip it.
            PolicyBoolean::PodCni => true,
            // On: these policy features granted their access unconditionally
            // before they were behind a boolean.
            PolicyBoolean::PodNvidiaGpu | PolicyBoolean::PodNeuron => true,
            // Off: new access, and the TPM in particular holds the node's
            // identity. Pods get it only once it is switched on.
            PolicyBoolean::PodKvm | PolicyBoolean::PodTpm => false,
            // Off: a CDI spec can name hooks that the CRI containerd's runc
            // runs on the host, so writing one amounts to control of the node.
            PolicyBoolean::PodCdi => false,
        };

        Def {
            boolean: self,
            default,
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every boolean's definition builds without panicking.
    #[test]
    fn every_boolean_builds() {
        for boolean in PolicyBoolean::iter() {
            boolean.definition();
        }
    }

    /// Every boolean's definition compiles to CIL without panicking.
    #[test]
    fn every_boolean_compiles() {
        for boolean in PolicyBoolean::iter() {
            boolean.definition().rules();
        }
    }
}
