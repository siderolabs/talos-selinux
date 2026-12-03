use std::{collections::HashSet, fmt::Display};

use crate::{
    classes::{ObjectClass, PermissionSet},
    domains::Domain,
};

/// The target of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Target {
    /// The source domain itself (`self` in CIL).
    SelfDomain,
    /// Another domain.
    Domain(Domain),
}

impl Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::SelfDomain => write!(f, "self"),
            Target::Domain(domain) => domain.fmt(f),
        }
    }
}

/// A policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Statement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Domain,
        target: Target,
        class: ObjectClass,
        /// Permission names, as they appear in CIL.
        permissions: Vec<String>,
    },
}

impl Statement {
    /// An allow rule granting `permissions` on their own class, listed in the
    /// order the class defines them.
    ///
    /// Returns `None` when `permissions` is empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: Domain,
        target: Target,
        permissions: &HashSet<P>,
    ) -> Option<Statement> {
        Statement::allow_as(source, target, P::CLASS, permissions)
    }

    /// Like [`Rule::allow`], but on `class` instead of the permissions' own
    /// class, for classes that share permission names, such as `capability`
    /// and `cap_userns`.
    pub(crate) fn allow_as<P: PermissionSet>(
        source: Domain,
        target: Target,
        class: ObjectClass,
        permissions: &HashSet<P>,
    ) -> Option<Statement> {
        if permissions.is_empty() {
            return None;
        }

        Some(Statement::Allow {
            source,
            target,
            class,
            permissions: P::iter()
                .filter(|p| permissions.contains(p))
                .map(|p| p.to_string())
                .collect(),
        })
    }
}

impl Display for Statement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Statement::Allow {
                source,
                target,
                class,
                permissions,
            } => write!(
                f,
                "(allow {source} {target} ({class} ({})))",
                permissions.join(" ")
            ),
        }
    }
}
