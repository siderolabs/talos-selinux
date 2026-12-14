// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The statements an entity may contribute to the policy.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    booleans::Boolean,
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{
        ObjectClass, Permission, PermissionSet,
        composites::CompositePermission,
        permissions::{file::FilePermissions, process::ProcessPermissions},
    },
    domains::domain::Domain,
    object::PolicyObject,
};

/// Enumeration of possible target domains for a process exec transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecInto {
    /// The domain of the process that ran it: no transition.
    Own,
    /// Another domain, picked by a type transition. There is one per source
    /// and executable, so every exec of it by that source lands there.
    Auto(Domain),
    /// Another domain, which the source asks for with `setexeccon`. For when
    /// several domains are entered through one executable, or the source also
    /// runs it in [`Own`](ExecInto::Own), which a type transition would rule
    /// out.
    Requested(Domain),
}

/// A statement an entity contributes to the policy. Intentionally a subset of CIL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntityStatement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Source,
        target: Target,
        class: ObjectClass,
        /// Permissions of `class`.
        permissions: BTreeSet<Permission>,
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
        let permissions: BTreeSet<Permission> = permissions.into_iter().map(Into::into).collect();
        assert!(
            !permissions.is_empty(),
            "allow {source} {target} ({}) grants no permissions",
            P::CLASS
        );

        EntityStatement::Allow {
            source,
            target,
            class: P::CLASS,
            permissions,
        }
    }

    /// The allow rules granting `source` the permissions of `composite` on
    /// objects of `target`: one rule for each class the composite spans, in
    /// the order the classes are defined.
    pub(crate) fn allow_composite(
        source: impl Into<Source>,
        target: impl Into<Target>,
        composite: CompositePermission,
    ) -> Vec<EntityStatement> {
        let source = source.into();
        let target = target.into();

        let mut by_class: BTreeMap<ObjectClass, BTreeSet<Permission>> = BTreeMap::new();
        for permission in composite.definition().permissions() {
            by_class
                .entry(permission.class())
                .or_default()
                .insert(*permission);
        }

        by_class
            .into_iter()
            .map(|(class, permissions)| EntityStatement::Allow {
                source,
                target,
                class,
                permissions,
            })
            .collect()
    }

    /// A rule to tell linux what the labels of new objects/processes should be.
    /// This is done by telling that labels objects of `class` that `source`
    /// creates from objects of `target` with the type of `result`.
    ///
    /// For the `process` class, `target` is the executable and `result` the
    /// domain the new process runs in. For the file classes, `target` is the
    /// parent directory.
    ///
    /// This only picks the label: the access itself still has to be allowed
    /// with a separate allow rule.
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

    /// The rules that let `source` execute files of `executable`, with the
    /// resulting process running in the domain `into` names.
    ///
    /// Whichever domain the process ends up in, the kernel opens
    /// `executable` as `source` before the domain changes (`file execute`,
    /// `read`, `open`, and `getattr` to look it up first), then:
    ///
    /// | `into`         | Also granted                                                                                       |
    /// |----------------|----------------------------------------------------------------------------------------------------|
    /// | `Own`          | `source` maps it (`file map`), and runs it in place (`file execute_no_trans`)                      |
    /// | `Auto(d)`      | `source` moves to `d` (`process transition`), `d` is entered through it and maps it (`file entrypoint execute map read`), and a type transition picks `d` |
    /// | `Requested(d)` | The same as `Auto(d)`, with `process setexec` on `source` for `setexeccon` in place of the type transition |
    ///
    /// # Panics
    ///
    /// When `into` names `source` itself: that is no transition, and is
    /// [`ExecInto::Own`] instead.
    pub(crate) fn exec(source: Domain, executable: Domain, into: ExecInto) -> Vec<EntityStatement> {
        let opened = [
            FilePermissions::Execute,
            FilePermissions::GetAttr,
            FilePermissions::Open,
            FilePermissions::Read,
        ];
        let transition = |domain: Domain| {
            assert!(
                source != domain,
                "exec of {executable} by {source} stays in {source}: that is ExecInto::Own"
            );
            vec![
                // Source needs to be able to read/call execve/open read the executable in executable.
                EntityStatement::allow(source, executable, opened),
                // Source needs to be able to transition a process into domain
                EntityStatement::allow(source, domain, [ProcessPermissions::Transition]),
                // The final domain needs to be able to exec the source file from executable.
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
        };

        match into {
            ExecInto::Own => vec![EntityStatement::allow(
                source,
                executable,
                opened
                    .into_iter()
                    .chain([FilePermissions::ExecuteNoTrans, FilePermissions::Map]),
            )],
            ExecInto::Auto(domain) => {
                let mut statements = transition(domain);
                // If auto, we are telling the kernel to perform this relabeling, and not force the process
                // to set labels for us.
                statements.push(EntityStatement::type_transition(
                    source,
                    executable,
                    ObjectClass::Process,
                    domain,
                ));
                statements
            }
            ExecInto::Requested(domain) => {
                let mut statements = transition(domain);
                statements.push(EntityStatement::allow(
                    source,
                    Target::SelfDomain,
                    [ProcessPermissions::SetExec],
                ));
                statements
            }
        }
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
