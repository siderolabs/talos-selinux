// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The variants of the policy that invariants are checked on.

use std::{collections::BTreeSet, fmt::Display};

use crate::config::PolicyConfig;

use super::policy_forms::{abstract_policy::AbstractPolicy, resolved_policy::ResolvedPolicy};

/// One policy the generator can produce, in one state of its booleans.
#[derive(Debug, Clone)]
pub(crate) struct Variant {
    /// What the configuration it was generated from includes.
    configuration: &'static str,
    policy: ResolvedPolicy,
}

impl Variant {
    /// The policy of this variant.
    pub(crate) fn policy(&self) -> &ResolvedPolicy {
        &self.policy
    }
}

impl Display for Variant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} policy with {}",
            self.configuration,
            self.policy.state()
        )
    }
}

/// The configurations to check, and a name for each.
///
/// There are too many to check them all, one for each set of extension
/// services and policy features. The full one is enough for anything a policy
/// must never allow, because the others only leave rules out of it, which
/// `the_full_policy_holds_every_other` checks. The minimal one is the other
/// extreme, for what leaving rules out could break.
fn configurations() -> [(&'static str, PolicyConfig); 2] {
    [
        ("full", PolicyConfig::default()),
        (
            "minimal",
            PolicyConfig {
                extensions: BTreeSet::new(),
                policy_features: BTreeSet::new(),
            },
        ),
    ]
}

/// Every variant to check: each of the [`configurations`], in each state of
/// its booleans.
pub(crate) fn variants() -> impl Iterator<Item = Variant> {
    configurations()
        .into_iter()
        .flat_map(|(configuration, config)| {
            AbstractPolicy::from(&config)
                .resolutions()
                .map(|policy| Variant {
                    configuration,
                    policy,
                })
                .collect::<Vec<_>>()
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Every statement of the policy with one extension service or policy
    /// feature is in the full policy too. A configuration's statements are
    /// those of its parts, so this goes for every configuration.
    #[test]
    fn the_full_policy_holds_every_other() {
        let full = PolicyConfig::default();
        let none = PolicyConfig {
            extensions: BTreeSet::new(),
            policy_features: BTreeSet::new(),
        };
        let with_extension = full.extensions.iter().map(|&extension| PolicyConfig {
            extensions: BTreeSet::from([extension]),
            ..none.clone()
        });
        let with_feature = full.policy_features.iter().map(|&feature| PolicyConfig {
            policy_features: BTreeSet::from([feature]),
            ..none.clone()
        });

        let policy = AbstractPolicy::full();
        let statements: HashSet<String> = policy
            .statements()
            .iter()
            .map(ToString::to_string)
            .collect();
        for config in with_extension.chain(with_feature).chain([none.clone()]) {
            for statement in AbstractPolicy::from(&config).statements() {
                assert!(
                    statements.contains(&statement.to_string()),
                    "{statement} is in the policy of {config:?}, but not in the full one"
                );
            }
        }
    }
}
