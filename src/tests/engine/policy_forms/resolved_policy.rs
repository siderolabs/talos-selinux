// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! A policy as the kernel enforces it in one state of its booleans.

use std::fmt::Display;

use crate::{
    cil::{CILStatement, CILStatementKind},
    tests::engine::booleans::PolicyBooleanState,
};

use super::abstract_policy::AbstractPolicy;

/// A policy in one state of its booleans: the statements in force, with no
/// conditionals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedPolicy {
    state: PolicyBooleanState,
    statements: Vec<CILStatement>,
}

impl ResolvedPolicy {
    /// What of `policy` is in force while the booleans are as `state` says:
    /// each conditional replaced by the statements of its branch in force, and
    /// the declarations of the booleans, now fixed, left out.
    ///
    /// This is the only way to make one, so none holds a conditional.
    pub(super) fn new(policy: AbstractPolicy, state: &PolicyBooleanState) -> ResolvedPolicy {
        let statements = policy
            .into_statements()
            .into_iter()
            .flat_map(|statement| match statement {
                CILStatement::BooleanIf {
                    boolean,
                    true_statements,
                    false_statements,
                } => {
                    if state.get(boolean) {
                        true_statements
                    } else {
                        false_statements
                    }
                }
                CILStatement::Boolean { .. } => vec![],
                statement => vec![statement],
            })
            .collect();

        ResolvedPolicy {
            state: state.clone(),
            statements,
        }
    }

    /// The state of the booleans this policy is in force in.
    pub(crate) fn state(&self) -> &PolicyBooleanState {
        &self.state
    }

    /// The statements in force, as generated.
    pub(crate) fn statements(&self) -> &[CILStatement] {
        &self.statements
    }

    /// The statements `keep` says to keep.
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
        for statement in &self.statements {
            writeln!(f, "{statement}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        classes::permissions::file::FilePermissions, domains::domain::Domain as D,
        tests::engine::policy_forms::abstract_policy::tests::allow,
    };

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
