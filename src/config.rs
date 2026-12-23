// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The configuration manifest: which optional parts of the policy to generate.
//!
//! A manifest is YAML, for example:
//!
//! ```yaml
//! extensions:
//!   - tailscaled
//!   - iscsid
//! policyFeatures:
//!   - pod-nvidia-gpu-access
//! ```
//!
//! A list left out is empty, so a manifest with neither list generates a policy
//! with no extension services and no policy features.

use std::{collections::BTreeSet, fs::File, io, path::Path};

use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator;

use crate::entities::{extension::ExtensionEntity, policy_features::PolicyFeatureEntity};

/// Configuration for the policy to generate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyConfig {
    /// The system extension services the policy covers.
    #[serde(default)]
    pub(crate) extensions: BTreeSet<ExtensionEntity>,
    /// The policy features the policy grants.
    #[serde(default)]
    pub(crate) policy_features: BTreeSet<PolicyFeatureEntity>,
}

impl Default for PolicyConfig {
    /// A config with every extension service and every policy feature, used
    /// when no manifest is given.
    fn default() -> Self {
        PolicyConfig {
            extensions: ExtensionEntity::iter().collect(),
            policy_features: PolicyFeatureEntity::iter().collect(),
        }
    }
}

impl PolicyConfig {
    /// Reads a config manifest from the YAML file at `path`.
    pub(crate) fn from_file(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;

        serde_norway::from_reader(file).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid config {}: {error}", path.display()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest names extensions and policy features in kebab-case.
    #[test]
    fn parses_manifest() {
        let config: PolicyConfig = serde_norway::from_str(
            "extensions: [tailscaled, qemu-guest-agent]\npolicyFeatures: [pod-nvidia-gpu-access]\n",
        )
        .unwrap();

        assert_eq!(
            config,
            PolicyConfig {
                extensions: BTreeSet::from([
                    ExtensionEntity::Tailscaled,
                    ExtensionEntity::QemuGuestAgent,
                ]),
                policy_features: BTreeSet::from([PolicyFeatureEntity::PodNvidiaGpuAccess]),
            }
        );
    }

    /// Lists left out of a manifest are empty, not the default's full lists.
    #[test]
    fn missing_lists_are_empty() {
        let config: PolicyConfig = serde_norway::from_str("{}").unwrap();

        assert!(config.extensions.is_empty());
        assert!(config.policy_features.is_empty());
    }

    /// Unknown entries and unknown fields are rejected, not ignored.
    #[test]
    fn rejects_unknown_names() {
        assert!(serde_norway::from_str::<PolicyConfig>("extensions: [nope]").is_err());
        assert!(serde_norway::from_str::<PolicyConfig>("policyFeatures: [nope]").is_err());
        assert!(serde_norway::from_str::<PolicyConfig>("extension: [tailscaled]").is_err());
    }

    #[test]
    fn deduplicates() {
        assert!(
            serde_norway::from_str::<PolicyConfig>(
                "extensions: [qemu-guest-agent, qemu-guest-agent]"
            )
            .is_ok()
        )
    }

    /// Every config survives a round trip through YAML.
    #[test]
    fn round_trips() {
        let config = PolicyConfig::default();
        let yaml = serde_norway::to_string(&config).unwrap();

        assert_eq!(
            serde_norway::from_str::<PolicyConfig>(&yaml).unwrap(),
            config
        );
    }
}
