// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The normal form of a policy's statements, in which how a rule happens to
//! be written does not show:
//!
//! - each allow rule grants one permission, and each attribute set puts one
//!   domain in its attribute;
//! - each conditional holds one statement, in one branch;
//! - the statements are sorted by their CIL, each once.
//!
//! Two policies that say the same thing in different words are then equal,
//! and one policy's rules are all part of another's exactly when its
//! statements are a subset of the other's.

use crate::cil::CILStatement;

/// `statements` in normal form: split into the smallest statements that say
/// the same, sorted by their CIL, each once.
pub(super) fn normalize(statements: impl IntoIterator<Item = CILStatement>) -> Vec<CILStatement> {
    let mut normal: Vec<CILStatement> = statements.into_iter().flat_map(split).collect();
    normal.sort_by_cached_key(ToString::to_string);
    normal.dedup();
    normal
}

/// `statements`, one to a line.
pub(super) fn write_lines(
    f: &mut std::fmt::Formatter<'_>,
    statements: &[CILStatement],
) -> std::fmt::Result {
    for statement in statements {
        writeln!(f, "{statement}")?;
    }
    Ok(())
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
        classes::permissions::file::FilePermissions as File,
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
        tests::engine::policy_forms::abstract_policy::tests::allow,
    };

    #[test]
    fn wording_does_not_matter() {
        let at_once = normalize([
            allow(D::Pod, D::KvmDevice, [File::Read, File::Write]),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::Pod, D::PodPrivileged],
            },
        ]);
        let piecemeal = normalize([
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::PodPrivileged],
            },
            allow(D::Pod, D::KvmDevice, [File::Write]),
            allow(D::Pod, D::KvmDevice, [File::Read]),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![D::Pod],
            },
            allow(D::Pod, D::KvmDevice, [File::Read]),
        ]);

        assert_eq!(at_once, piecemeal);
        assert_eq!(at_once.len(), 4);
    }

    #[test]
    fn rules_granting_nothing_go() {
        let statements = normalize([
            allow(D::Pod, D::KvmDevice, []),
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: vec![],
            },
        ]);
        assert!(statements.is_empty(), "{statements:?}");
    }

    #[test]
    fn conditionals_hold_one_statement() {
        let statements = normalize([CILStatement::BooleanIf {
            boolean: PolicyBoolean::PodKvm,
            true_statements: vec![allow(D::Pod, D::KvmDevice, [File::Read, File::Write])],
            false_statements: vec![allow(D::Pod, D::TpmDevice, [File::Read])],
        }]);

        assert_eq!(statements.len(), 3);
        for statement in statements {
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
}
