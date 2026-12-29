// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! A policy as compiled, its booleans still switches.

use std::fmt::Display;

use crate::{
    cil::{CILStatement, CompileCILRules},
    config::PolicyConfig,
    policy::SELinuxPolicy,
    tests::engine::booleans::PolicyBooleanState,
};

use super::{
    normal_form::{normalize, write_lines},
    resolved_policy::ResolvedPolicy,
};

/// A policy, its booleans still switches.
///
/// [`resolve`](Self::resolve) fixes them in one [`PolicyBooleanState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AbstractPolicy {
    statements: Vec<CILStatement>,
}

impl AbstractPolicy {
    /// The policy `statements` make up.
    pub(crate) fn new(statements: impl IntoIterator<Item = CILStatement>) -> AbstractPolicy {
        AbstractPolicy {
            statements: normalize(statements),
        }
    }

    /// The policy with every extension service and policy feature.
    pub(crate) fn full() -> AbstractPolicy {
        AbstractPolicy::from(&PolicyConfig::default())
    }

    /// The statements, in normal form.
    pub(crate) fn statements(&self) -> &[CILStatement] {
        &self.statements
    }

    /// The policy in force while the booleans are as `state` says: each
    /// conditional replaced by the statement of its branch in force, if
    /// that branch is the one it is in, and the declarations of the
    /// booleans, now fixed, left out.
    pub(crate) fn resolve(&self, state: &PolicyBooleanState) -> ResolvedPolicy {
        let in_force = self
            .statements
            .iter()
            .flat_map(|statement| match statement {
                CILStatement::BooleanIf {
                    boolean,
                    true_statements,
                    false_statements,
                } => {
                    if state.get(*boolean) {
                        true_statements.clone()
                    } else {
                        false_statements.clone()
                    }
                }
                CILStatement::Boolean { .. } => vec![],
                statement => vec![statement.clone()],
            });

        ResolvedPolicy::new(state.clone(), in_force)
    }

    /// The policy resolved in each state of its booleans.
    pub(crate) fn resolutions(&self) -> impl Iterator<Item = ResolvedPolicy> + '_ {
        PolicyBooleanState::every().map(|state| self.resolve(&state))
    }
}

impl From<&PolicyConfig> for AbstractPolicy {
    /// The policy `config` generates.
    fn from(config: &PolicyConfig) -> Self {
        AbstractPolicy::new(SELinuxPolicy::new(config).rules())
    }
}

impl Display for AbstractPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_lines(f, &self.statements)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        booleans::PolicyBoolean,
        cil::{CILStatementKind, Source, Target},
        classes::{PermissionSet, permissions::file::FilePermissions},
        domains::domain::Domain as D,
    };

    /// An allow rule granting `source` `permissions` on files of `target`.
    pub(in crate::tests::engine::policy_forms) fn allow(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = FilePermissions>,
    ) -> CILStatement {
        CILStatement::Allow {
            source: source.into(),
            target: target.into(),
            class: FilePermissions::CLASS,
            permissions: permissions.into_iter().map(Into::into).collect(),
        }
    }

    /// pod_t reads kvm_device_t while pod_kvm is on, and tpm_device_t while
    /// it is off.
    fn conditional() -> Vec<CILStatement> {
        vec![
            CILStatement::Boolean {
                boolean: PolicyBoolean::PodKvm,
                default: false,
            },
            CILStatement::BooleanIf {
                boolean: PolicyBoolean::PodKvm,
                true_statements: vec![allow(D::Pod, D::KvmDevice, [FilePermissions::Read])],
                false_statements: vec![allow(D::Pod, D::TpmDevice, [FilePermissions::Read])],
            },
        ]
    }

    #[test]
    fn resolving_keeps_the_branch_in_force() {
        let policy = AbstractPolicy::new(conditional());
        let state = PolicyBooleanState::default();

        let on = policy.resolve(&state.clone().with(PolicyBoolean::PodKvm, true));
        assert_eq!(
            on.statements(),
            [allow(D::Pod, D::KvmDevice, [FilePermissions::Read])]
        );

        let off = policy.resolve(&state.with(PolicyBoolean::PodKvm, false));
        assert_eq!(
            off.statements(),
            [allow(D::Pod, D::TpmDevice, [FilePermissions::Read])]
        );
    }

    #[test]
    fn resolutions_are_one_per_state() {
        let policy = AbstractPolicy::new(conditional());
        let states: Vec<PolicyBooleanState> = PolicyBooleanState::every().collect();
        let resolved: Vec<ResolvedPolicy> = policy.resolutions().collect();

        assert_eq!(resolved.len(), states.len());
        for (policy, state) in resolved.iter().zip(&states) {
            assert_eq!(policy.state(), state);
        }
    }

    /// Resolving the real policy leaves no conditionals and no booleans.
    #[test]
    fn the_full_policy_resolves_completely() {
        let resolved = AbstractPolicy::full().resolve(&PolicyBooleanState::default());
        let left = resolved
            .clone()
            .only([CILStatementKind::BooleanIf, CILStatementKind::Boolean]);

        assert!(left.statements().is_empty(), "{left}");
        assert!(!resolved.statements().is_empty());
    }
}
