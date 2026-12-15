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
//! podFeatures:
//!   - nvidia-gpu
//! ```
//!
//! A list left out is empty, so a manifest with neither list generates a policy
//! with no extension services and no pod features.

use std::{collections::BTreeSet, fs::File, io, path::Path};

use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator;

use crate::entities::{extension::ExtensionEntity, pod_features::PodFeatureEntity};

/// Configuration for the policy to generate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyConfig {
    /// The system extension services the policy covers.
    #[serde(default)]
    pub(crate) extensions: BTreeSet<ExtensionEntity>,
    /// The pod features the policy grants.
    #[serde(default)]
    pub(crate) pod_features: BTreeSet<PodFeatureEntity>,
}

impl Default for PolicyConfig {
    /// A config with every extension service and every pod feature, used
    /// when no manifest is given.
    fn default() -> Self {
        PolicyConfig {
            extensions: ExtensionEntity::iter().collect(),
            pod_features: PodFeatureEntity::iter().collect(),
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

    /// A manifest names extensions and pod features in kebab-case.
    #[test]
    fn parses_manifest() {
        let config: PolicyConfig = serde_norway::from_str(
            "extensions: [tailscaled, qemu-guest-agent]\npodFeatures: [nvidia-gpu]\n",
        )
        .unwrap();

        assert_eq!(
            config,
            PolicyConfig {
                extensions: BTreeSet::from([
                    ExtensionEntity::Tailscaled,
                    ExtensionEntity::QemuGuestAgent,
                ]),
                pod_features: BTreeSet::from([PodFeatureEntity::NvidiaGpu]),
            }
        );
    }

    /// Lists left out of a manifest are empty, not the default's full lists.
    #[test]
    fn missing_lists_are_empty() {
        let config: PolicyConfig = serde_norway::from_str("{}").unwrap();

        assert!(config.extensions.is_empty());
        assert!(config.pod_features.is_empty());
    }

    /// Unknown entries and unknown fields are rejected, not ignored.
    #[test]
    fn rejects_unknown_names() {
        assert!(serde_norway::from_str::<PolicyConfig>("extensions: [nope]").is_err());
        assert!(serde_norway::from_str::<PolicyConfig>("podFeatures: [nope]").is_err());
        assert!(serde_norway::from_str::<PolicyConfig>("extension: [tailscaled]").is_err());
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
