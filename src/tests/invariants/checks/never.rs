// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The invariant that no rule grants something: `neverallow`.

use std::{collections::BTreeSet, fmt::Display};

use crate::{
    classes::Permission,
    tests::{
        engine::{domains::Domains, policy_forms::access_policy::AccessPolicy},
        invariants::{Invariant, violation::Violation},
    },
};

/// No domain of `source` has any of `permissions` on any domain of `target`.
///
/// A domain in both sets is held to it on itself as well, so a rule on `self`
/// can violate it.
#[derive(Debug, Clone)]
pub(crate) struct Never {
    description: &'static str,
    source: Domains,
    target: Domains,
    permissions: BTreeSet<Permission>,
}

impl Never {
    /// `source` never has any of `permissions` on `target`, which is to say
    /// `description`.
    ///
    /// # Panics
    ///
    /// When `source`, `target` or `permissions` is empty: that would hold of
    /// any policy.
    pub(crate) fn allow(
        description: &'static str,
        source: impl Into<Domains>,
        target: impl Into<Domains>,
        permissions: impl IntoIterator<Item = impl Into<Permission>>,
    ) -> Never {
        let never = Never {
            description,
            source: source.into(),
            target: target.into(),
            permissions: permissions.into_iter().map(Into::into).collect(),
        };
        assert!(
            !never.source.domains().is_empty()
                && !never.target.domains().is_empty()
                && !never.permissions.is_empty(),
            "\"{never}\" says nothing"
        );
        never
    }
}

impl Invariant for Never {
    fn description(&self) -> &'static str {
        self.description
    }

    /// Violated by each permission a domain of `source` has on one of
    /// `target`.
    fn check(&self, policy: &AccessPolicy) -> Result<(), Vec<Violation>> {
        let mut violations = vec![];
        for &permission in &self.permissions {
            for (source, target) in policy.pairs(permission) {
                if self.source.contains(source)
                    && self.target.contains(target)
                    && let Some(statement) = policy.statement(source, target, permission)
                {
                    violations.push(Violation::Granted {
                        source,
                        target,
                        permission,
                        rule: statement.origin().clone(),
                    });
                }
            }
        }
        Violation::outcome(violations)
    }
}

impl Display for Never {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let permissions: Vec<String> = self
            .permissions
            .iter()
            .map(|permission| format!("{} {permission}", permission.class()))
            .collect();
        write!(
            f,
            "never allow {} on {}: {}",
            self.source,
            self.target,
            permissions.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cil::Target,
        classes::permissions::{
            file::FilePermissions as File, process::ProcessPermissions as Process,
        },
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
        entities::statement::EntityStatement as ES,
        tests::engine::policy_forms::access_policy::tests::access,
    };

    /// What `never` finds in a policy of `rules`, in words.
    fn violations(never: Never, rules: impl IntoIterator<Item = ES>) -> Vec<String> {
        let found = never.check(&access(rules)).err().unwrap_or_default();
        found.iter().map(Violation::to_string).collect()
    }

    #[test]
    fn finds_the_rule_that_grants_it() {
        assert_eq!(
            violations(
                Never::allow("test", CD::Pod, D::Init, [Process::Ptrace]),
                [
                    ES::allow(D::Pod, D::Init, [Process::SigChld, Process::Ptrace]),
                    // Another source, target and permission, all fine.
                    ES::allow(D::Kernel, D::Init, [Process::Ptrace]),
                    ES::allow(D::Pod, D::Udev, [Process::Ptrace]),
                ]
            ),
            ["pod_t has process ptrace on init_t: (allow pod_t init_t (process (sigchld ptrace)))"]
        );
    }

    #[test]
    fn holds_when_nothing_grants_it() {
        assert!(
            violations(
                Never::allow("test", CD::Pod, D::Init, [Process::Ptrace]),
                [ES::allow(D::Pod, D::Init, [Process::SigChld])]
            )
            .is_empty()
        );
    }

    #[test]
    fn covers_self() {
        assert_eq!(
            violations(
                Never::allow("test", CD::Pod, CD::Pod, [Process::Ptrace]),
                [ES::allow(D::Pod, Target::SelfDomain, [Process::Ptrace])]
            )
            .len(),
            1
        );
    }

    #[test]
    #[should_panic(expected = "says nothing")]
    fn no_sources_panics() {
        Never::allow(
            "test",
            Domains::from(D::Pod).difference(CD::Pod),
            D::BinExec,
            [File::Write],
        );
    }
}
