// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The policy as the analysis reads it.
//!
//! An [`AbstractPolicy`] is a policy as compiled, its booleans still
//! switches. [`resolve`](AbstractPolicy::resolve) fixes them in one
//! [`PolicyBooleanState`], giving the [`ResolvedPolicy`] the kernel enforces
//! in that state: no conditionals left, only what is in force.
//!
//! Both keep their statements in a normal form, so how a rule happens to be
//! written does not show:
//!
//! - each allow rule grants one permission, and each attribute set puts one
//!   domain in its attribute;
//! - each conditional holds one statement, in one branch;
//! - the statements are sorted by their CIL, each once.
//!
//! Two policies that say the same thing in different words are then equal,
//! and one policy's rules are all part of another's exactly when its
//! statements are a subset of the other's.

use std::fmt::Display;

use crate::{
    cil::{CILStatement, CILStatementKind, CompileCILRules},
    config::PolicyConfig,
    policy::SELinuxPolicy,
};

use super::booleans::PolicyBooleanState;

/// A policy, its booleans still switches.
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

        ResolvedPolicy {
            state: state.clone(),
            statements: normalize(in_force),
        }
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

/// A policy in one state of its booleans: the statements in force, with no
/// conditionals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedPolicy {
    state: PolicyBooleanState,
    statements: Vec<CILStatement>,
}

impl ResolvedPolicy {
    /// The state of the booleans this policy is in force in.
    pub(crate) fn state(&self) -> &PolicyBooleanState {
        &self.state
    }

    /// The statements in force, in normal form.
    pub(crate) fn statements(&self) -> &[CILStatement] {
        &self.statements
    }

    /// The statements `keep` says to keep.
    ///
    /// Dropping statements keeps the rest sorted and each once, so the
    /// policy stays in normal form.
    pub(crate) fn filter(mut self, keep: impl Fn(&CILStatement) -> bool) -> ResolvedPolicy {
        self.statements.retain(keep);
        self
    }

    /// The statements of the `kinds` given.
    pub(crate) fn only(self, kinds: impl IntoIterator<Item = CILStatementKind>) -> ResolvedPolicy {
        let kinds: Vec<CILStatementKind> = kinds.into_iter().collect();
        self.filter(|statement| kinds.contains(&statement.into()))
    }

    /// The statements of every kind but the `kinds` given.
    pub(crate) fn without(
        self,
        kinds: impl IntoIterator<Item = CILStatementKind>,
    ) -> ResolvedPolicy {
        let kinds: Vec<CILStatementKind> = kinds.into_iter().collect();
        self.filter(|statement| !kinds.contains(&statement.into()))
    }
}

impl Display for ResolvedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, ";; with {}", self.state)?;
        write_lines(f, &self.statements)
    }
}

/// `statements`, one to a line.
fn write_lines(f: &mut std::fmt::Formatter<'_>, statements: &[CILStatement]) -> std::fmt::Result {
    for statement in statements {
        writeln!(f, "{statement}")?;
    }
    Ok(())
}

/// `statements` in normal form: split into the smallest statements that say
/// the same, sorted by their CIL, each once.
fn normalize(statements: impl IntoIterator<Item = CILStatement>) -> Vec<CILStatement> {
    let mut normal: Vec<CILStatement> = statements.into_iter().flat_map(split).collect();
    normal.sort_by_cached_key(ToString::to_string);
    normal.dedup();
    normal
}

/// The smallest statements that together say what `statement` does.
///
/// Statements whose contents are ordered, such as the class order, stay
/// whole. An allow rule granting nothing, or an attribute set with no
/// domains, says nothing, and goes.
fn split(statement: CILStatement) -> Vec<CILStatement> {
    match statement {
        CILStatement::Allow {
            source,
            target,
            class,
            permissions,
        } => permissions
            .into_iter()
            .map(|permission| CILStatement::Allow {
                source,
                target,
                class,
                permissions: [permission].into(),
            })
            .collect(),
        CILStatement::TypeAttributeSet { attribute, domains } => domains
            .into_iter()
            .map(|domain| CILStatement::TypeAttributeSet {
                attribute,
                domains: vec![domain],
            })
            .collect(),
        CILStatement::BooleanIf {
            boolean,
            true_statements,
            false_statements,
        } => {
            let on = true_statements
                .into_iter()
                .flat_map(split)
                .map(|statement| CILStatement::BooleanIf {
                    boolean,
                    true_statements: vec![statement],
                    false_statements: vec![],
                });
            let off = false_statements
                .into_iter()
                .flat_map(split)
                .map(|statement| CILStatement::BooleanIf {
                    boolean,
                    true_statements: vec![],
                    false_statements: vec![statement],
                });
            on.chain(off).collect()
        }
        statement => vec![statement],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        booleans::PolicyBoolean,
        cil::{Source, Target},
        classes::{PermissionSet, permissions::file::FilePermissions},
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
    };

    /// An allow rule granting `source` `permissions` on files of `target`.
    fn allow(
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
    fn wording_does_not_matter() {
        let at_once = AbstractPolicy::new([
            allow(
                D::Pod,
                D::KvmDevice,
                [FilePermissions::Read, FilePermissions::Write],
            ),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::Pod, D::PodPrivileged],
            },
        ]);
        let piecemeal = AbstractPolicy::new([
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::PodPrivileged],
            },
            allow(D::Pod, D::KvmDevice, [FilePermissions::Write]),
            allow(D::Pod, D::KvmDevice, [FilePermissions::Read]),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::Pod],
            },
            allow(D::Pod, D::KvmDevice, [FilePermissions::Read]),
        ]);

        assert_eq!(at_once, piecemeal);
        assert_eq!(at_once.statements().len(), 4);
    }

    #[test]
    fn rules_granting_nothing_go() {
        let policy = AbstractPolicy::new([
            allow(D::Pod, D::KvmDevice, []),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![],
            },
        ]);
        assert!(policy.statements().is_empty(), "{policy}");
    }

    #[test]
    fn conditionals_hold_one_statement() {
        let policy = AbstractPolicy::new([CILStatement::BooleanIf {
            boolean: PolicyBoolean::PodKvm,
            true_statements: vec![allow(
                D::Pod,
                D::KvmDevice,
                [FilePermissions::Read, FilePermissions::Write],
            )],
            false_statements: vec![allow(D::Pod, D::TpmDevice, [FilePermissions::Read])],
        }]);

        assert_eq!(policy.statements().len(), 3);
        for statement in policy.statements() {
            let CILStatement::BooleanIf {
                true_statements,
                false_statements,
                ..
            } = statement
            else {
                panic!("{statement} is not a conditional");
            };
            assert_eq!(true_statements.len() + false_statements.len(), 1);
        }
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

    #[test]
    fn only_and_without_split_by_kind() {
        let resolved = AbstractPolicy::new([
            allow(D::Pod, D::KvmDevice, [FilePermissions::Read]),
            CILStatement::Type { domain: D::Pod },
        ])
        .resolve(&PolicyBooleanState::default());

        assert_eq!(
            resolved.clone().only([CILStatementKind::Type]).statements(),
            [CILStatement::Type { domain: D::Pod }]
        );
        assert_eq!(
            resolved.without([CILStatementKind::Type]).statements(),
            [allow(D::Pod, D::KvmDevice, [FilePermissions::Read])]
        );
    }
}
