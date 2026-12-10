//! The statements an entity may contribute to the policy.

use std::collections::HashSet;

use crate::{
    booleans::Boolean,
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{ObjectClass, PermissionSet, file::FilePermissions, process::ProcessPermissions},
    domains::domain::Domain,
};

/// A statement an entity contributes to the policy. Intentionally a subset of CIL.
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
    BooleanIf {
        boolean: Boolean,
        statements: Vec<EntityStatement>,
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

    /// The rules that let `source` execute files of `executable` and run the
    /// resulting process in `domain`.
    ///
    /// Unlike [`process_transition`](EntityStatement::process_transition),
    /// which only picks the domain, this covers what the kernel checks on the
    /// executable and the change of domain on `execve`:
    ///
    /// * `source` may open and execute `executable`: the kernel opens it
    ///   read-only as `source`, before the domain changes (`file execute`,
    ///   `read`, `open`, and `getattr` to look it up first);
    /// * `source` may move into `domain` (`process transition`);
    /// * `domain` may be entered through `executable` (`file entrypoint`);
    /// * `domain` may map `executable` into memory: the kernel maps it after
    ///   the domain has changed (`file map`, with `read` and `execute` for a
    ///   readable, executable mapping);
    /// * the type transition that picks `domain`.
    ///
    /// # Panics
    ///
    /// When `domain` is `source`: that is no transition, and is granted with
    /// [`exec_self_transition`](EntityStatement::exec_self_transition)
    /// instead.
    pub(crate) fn exec_transition(
        source: Domain,
        executable: Domain,
        domain: Domain,
    ) -> Vec<EntityStatement> {
        let mut statements = EntityStatement::exec_labeled_transition(source, executable, domain);
        statements.push(EntityStatement::process_transition(
            source, executable, domain,
        ));

        statements
    }

    /// The rules that let `source` execute files of `executable` and run the
    /// resulting process in `domain`, when `source` asks for `domain` itself
    /// (`setexeccon`) instead of having a type transition pick it.
    ///
    /// These are the rules of an
    /// [`exec_transition`](EntityStatement::exec_transition) without its type
    /// transition. A type transition gives one domain per source and
    /// executable, so this is the one to use when several domains are entered
    /// through the same executable, or when `source` also runs it without
    /// changing domain.
    ///
    /// `source` also needs `process setexec` on itself to ask for a domain.
    /// That is not part of this: it is granted once, however many domains
    /// `source` launches.
    ///
    /// # Panics
    ///
    /// When `domain` is `source`: that is no transition, and is granted with
    /// [`exec_self_transition`](EntityStatement::exec_self_transition)
    /// instead.
    pub(crate) fn exec_labeled_transition(
        source: Domain,
        executable: Domain,
        domain: Domain,
    ) -> Vec<EntityStatement> {
        assert!(
            source != domain,
            "exec transition of {source} through {executable} stays in {source}"
        );

        vec![
            EntityStatement::allow(
                source,
                executable,
                [
                    FilePermissions::Execute,
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                ],
            ),
            EntityStatement::allow(source, domain, [ProcessPermissions::Transition]),
            EntityStatement::allow(
                domain,
                executable,
                [
                    FilePermissions::Entrypoint,
                    FilePermissions::Execute,
                    FilePermissions::Map,
                    FilePermissions::Read,
                ],
            ),
        ]
    }

    /// The rule that lets `source` execute files of `executable` and keep
    /// running in its own domain.
    ///
    /// This covers what the kernel checks on the executable on an `execve`
    /// that does not change domain: opening it (`file execute`, `read`,
    /// `open`, and `getattr` to look it up first), mapping it into memory
    /// (`file map`), and `file execute_no_trans` in place of the `process
    /// transition` and `file entrypoint` an
    /// [`exec_transition`](EntityStatement::exec_transition) needs. There is
    /// no type transition, since the domain stays the same.
    pub(crate) fn exec_self_transition(source: Domain, executable: Domain) -> EntityStatement {
        EntityStatement::allow(
            source,
            executable,
            [
                FilePermissions::Execute,
                FilePermissions::ExecuteNoTrans,
                FilePermissions::GetAttr,
                FilePermissions::Map,
                FilePermissions::Open,
                FilePermissions::Read,
            ],
        )
    }

    /// `statements`, in force only while `boolean` is on.
    ///
    /// # Panics
    ///
    /// When `statements` is empty, or holds another boolean conditional: CIL
    /// does not let them nest.
    pub(crate) fn boolean_if(
        boolean: Boolean,
        statements: impl IntoIterator<Item = EntityStatement>,
    ) -> EntityStatement {
        let statements: Vec<EntityStatement> = statements.into_iter().collect();
        assert!(
            !statements.is_empty(),
            "booleanif {boolean} conditions no statements"
        );
        assert!(
            !statements
                .iter()
                .any(|statement| matches!(statement, EntityStatement::BooleanIf { .. })),
            "booleanif {boolean} nests another booleanif"
        );

        EntityStatement::BooleanIf {
            boolean,
            statements,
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
            EntityStatement::BooleanIf {
                boolean,
                statements,
            } => vec![CILStatement::BooleanIf {
                boolean: *boolean,
                statements: statements.iter().flat_map(CompileCILRules::rules).collect(),
            }],
        }
    }
}
