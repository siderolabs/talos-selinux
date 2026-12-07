//! The statements an entity may contribute to the policy.

use std::collections::HashSet;

use crate::{
    cil::{CILStatement, CompileCILRules, Target},
    classes::{ObjectClass, PermissionSet},
    domains::domain::Domain,
};

/// A statement an entity contributes to the policy.
///
/// Entities may only contribute the statements listed here, not any
/// [`CILStatement`]. Each one compiles to its CIL counterpart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntityStatement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Domain,
        target: Target,
        class: ObjectClass,
        /// Permission names, as they appear in CIL, in the order the class
        /// defines them.
        permissions: Vec<String>,
    },
}

impl EntityStatement {
    /// An allow rule granting `source` `permissions` on objects of `target`, in
    /// the permissions' own class.
    ///
    /// # Panics
    ///
    /// When `permissions` is empty: an allow rule has to grant something.
    pub(crate) fn allow<P: PermissionSet>(
        source: Domain,
        target: Target,
        permissions: impl IntoIterator<Item = P>,
    ) -> EntityStatement {
        let permissions: HashSet<P> = permissions.into_iter().collect();
        assert!(
            !permissions.is_empty(),
            "allow {source} {target} ({}) grants no permissions",
            P::CLASS
        );

        EntityStatement::Allow {
            source,
            target,
            class: P::CLASS,
            permissions: P::iter()
                .filter(|p| permissions.contains(p))
                .map(|p| p.to_string())
                .collect(),
        }
    }
}

impl CompileCILRules for EntityStatement {
    /// The CIL statement this statement compiles to.
    fn rules(&self) -> Vec<CILStatement> {
        match self {
            EntityStatement::Allow {
                source,
                target,
                class,
                permissions,
            } => vec![CILStatement::Allow {
                source: *source,
                target: *target,
                class: *class,
                permissions: permissions.clone(),
            }],
        }
    }
}
