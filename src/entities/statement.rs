//! The statements an entity may contribute to the policy.

use std::collections::HashSet;

use crate::{
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{ObjectClass, PermissionSet},
    domains::domain::Domain,
};

/// A statement an entity contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntityStatement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Source,
        target: Target,
        class: ObjectClass,
        /// Permission names, as they appear in CIL, in the order the class
        /// defines them.
        permissions: Vec<String>,
    },
    /// Labels objects of `class` that `source` creates from objects of `target`
    /// with the type of `result`.
    TypeTransition {
        source: Domain,
        target: Domain,
        class: ObjectClass,
        result: Domain,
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
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> EntityStatement {
        let source = source.into();
        let target = target.into();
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

    /// A rule that labels objects of `class` that `source` creates from objects
    /// of `target` with the type of `result`.
    ///
    /// For the `process` class, `target` is the executable and `result` the
    /// domain the new process runs in. For the file classes, `target` is the
    /// parent directory.
    ///
    /// This only picks the label: the access itself still has to be allowed.
    pub(crate) fn type_transition(
        source: Domain,
        target: Domain,
        class: ObjectClass,
        result: Domain,
    ) -> EntityStatement {
        EntityStatement::TypeTransition {
            source,
            target,
            class,
            result,
        }
    }

    /// A [type transition](EntityStatement::type_transition) that runs the
    /// processes `source` starts from executables of `executable` in `domain`.
    ///
    /// This only picks the domain: the transition still has to be allowed.
    pub(crate) fn process_transition(
        source: Domain,
        executable: Domain,
        domain: Domain,
    ) -> EntityStatement {
        EntityStatement::type_transition(source, executable, ObjectClass::Process, domain)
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
            EntityStatement::TypeTransition {
                source,
                target,
                class,
                result,
            } => vec![CILStatement::TypeTransition {
                source: *source,
                target: *target,
                class: *class,
                result: *result,
            }],
        }
    }
}
