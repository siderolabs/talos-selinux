// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! A policy as the kernel enforces it in one state of its booleans.

use std::fmt::Display;

use crate::{
    cil::{CILStatement, CILStatementKind},
    tests::engine::booleans::PolicyBooleanState,
};

use super::normal_form::{normalize, write_lines};

/// A policy in one state of its booleans: the statements in force, with no
/// conditionals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedPolicy {
    state: PolicyBooleanState,
    statements: Vec<CILStatement>,
}

impl ResolvedPolicy {
    /// The policy with `statements` in force, which it has while the booleans
    /// are as `state` says.
    ///
    /// For [`AbstractPolicy::resolve`](super::abstract_policy::AbstractPolicy::resolve),
    /// which leaves no conditionals in `statements`.
    pub(super) fn new(
        state: PolicyBooleanState,
        statements: impl IntoIterator<Item = CILStatement>,
    ) -> ResolvedPolicy {
        ResolvedPolicy {
            state,
            statements: normalize(statements),
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        classes::permissions::file::FilePermissions, domains::domain::Domain as D,
        tests::engine::policy_forms::abstract_policy::tests::allow,
    };

    #[test]
    fn only_and_without_split_by_kind() {
        let resolved = ResolvedPolicy::new(
            PolicyBooleanState::default(),
            [
                allow(D::Pod, D::KvmDevice, [FilePermissions::Read]),
                CILStatement::Type { domain: D::Pod },
            ],
        );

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
