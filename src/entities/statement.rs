// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The statements an entity may contribute to the policy.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    booleans::PolicyBoolean,
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{
        ObjectClass, Permission, PermissionSet,
        composites::CompositePermission,
        permissions::{
            blk_file::BlkFilePermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
            fifo_file::FifoFilePermissions, file::FilePermissions, lnk_file::LnkFilePermissions,
            process::ProcessPermissions, sock_file::SockFilePermissions,
        },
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

/// Enumeration of possible types for an object created in a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(unused)]
pub(crate) enum CreateAs {
    /// The type of the parent directory, by inheritance: no transition.
    Parent,
    /// Another type, picked by a type transition. There is one per creator,
    /// parent and class, so everything of that class the creator makes in
    /// that parent gets it.
    Auto(Domain),
    /// Another type, which the creator asks for with `setfscreatecon`. For
    /// when one creator makes several types in the same parent, or also
    /// makes [`Parent`](CreateAs::Parent) typed objects there, which a type
    /// transition would rule out.
    Requested(Domain),
}

/// A statement an entity contributes to the policy. Intentionally a subset of CIL.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(unused)]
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
    /// `true_statements` in force while `boolean` is on, and
    /// `false_statements` while it is off. An empty `false_statements` leaves
    /// out the false branch.
    BooleanIf {
        boolean: PolicyBoolean,
        true_statements: Vec<EntityStatement>,
        false_statements: Vec<EntityStatement>,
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
    #[allow(unused)]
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
    /// Whichever domain the process ends up in, the kernel opens `executable`
    /// as `source` before the domain changes, so `source` always gets
    /// `file (getattr open read execute)` on it. On top of that:
    ///
    /// - [`Own`](ExecInto::Own): `source` runs it in place and maps it
    ///   (`file (execute_no_trans map)`).
    /// - [`Auto(d)`](ExecInto::Auto): `source` may move to `d`
    ///   (`process transition`), `d` may be entered through `executable` and
    ///   map it (`file (entrypoint execute map read)`), and a type transition
    ///   picks `d`.
    /// - [`Requested(d)`](ExecInto::Requested): the same as `Auto(d)`, but in
    ///   place of the type transition, `source` gets `process setexec` on
    ///   itself, to ask for `d` with `setexeccon`.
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

    /// The rules that let `creator` create objects of `classes` in
    /// directories of `parent`, with the type `created` names.
    ///
    /// Whatever type the objects end up with, `creator` adds their entries to
    /// `parent` (`dir (search write add_name)`), and creates them as that type
    /// (`create` in each of `classes`). On top of that:
    ///
    /// - [`Parent`](CreateAs::Parent): nothing; the objects inherit `parent`'s
    ///   type.
    /// - [`Auto(t)`](CreateAs::Auto): a type transition picks `t`, one for
    ///   each of `classes`.
    /// - [`Requested(t)`](CreateAs::Requested): `creator` gets
    ///   `process setfscreate` on itself, to ask for `t` with
    ///   `setfscreatecon`.
    ///
    /// Whatever else `creator` does with the objects once created (write,
    /// rename, unlink, ...) is still granted separately.
    ///
    /// # Panics
    ///
    /// When `classes` is empty or holds a class other than `file`, `dir`,
    /// `lnk_file`, `chr_file`, `blk_file`, `sock_file`, or `fifo_file`, or
    /// when `created` names `parent` itself: that is no transition, and is
    /// [`CreateAs::Parent`] instead.
    pub(crate) fn create(
        creator: Domain,
        parent: Domain,
        classes: impl IntoIterator<Item = ObjectClass>,
        created: CreateAs,
    ) -> Vec<EntityStatement> {
        let classes: BTreeSet<ObjectClass> = classes.into_iter().collect();
        assert!(!classes.is_empty(), "{creator} creates nothing in {parent}");
        let creates: BTreeMap<ObjectClass, Permission> = classes
            .iter()
            .map(|&class| match create_permission(class) {
                Some(create) => (class, create),
                None => panic!(
                    "{creator} creates {class} in {parent}: {class} is not created in a directory"
                ),
            })
            .collect();
        let result = match created {
            CreateAs::Parent => parent,
            CreateAs::Auto(result) | CreateAs::Requested(result) => {
                assert!(
                    parent != result,
                    "{creator} creating {result} in {parent} inherits it: that is CreateAs::Parent"
                );
                result
            }
        };

        let mut statements = vec![EntityStatement::allow(
            creator,
            parent,
            [
                DirPermissions::Search,
                DirPermissions::Write,
                DirPermissions::AddName,
            ],
        )];
        statements.extend(
            creates
                .iter()
                .map(|(&class, &create)| EntityStatement::Allow {
                    source: creator.into(),
                    target: result.into(),
                    class,
                    permissions: BTreeSet::from([create]),
                }),
        );

        match created {
            CreateAs::Parent => {}
            CreateAs::Auto(result) => statements.extend(
                creates
                    .keys()
                    .map(|&class| EntityStatement::type_transition(creator, parent, class, result)),
            ),
            CreateAs::Requested(_) => statements.push(EntityStatement::allow(
                creator,
                Target::SelfDomain,
                [ProcessPermissions::SetFsCreate],
            )),
        }

        statements
    }

    /// The rules that let `relabeler` change the type of filesystem objects
    /// (`file`, `dir`, `lnk_file`, `chr_file`, `blk_file`, `sock_file` and
    /// `fifo_file`) from `from` to `to`.
    ///
    /// The kernel checks a relabel twice, with `relabeler` as the source both
    /// times: `relabelfrom` against the object's current type, and
    /// `relabelto` against its new one. The two have different targets, so
    /// this is two allow rules for each class.
    ///
    /// The kernel also checks `filesystem associate` with the new type as the
    /// source and the filesystem's type as the target. This does not grant
    /// that: it belongs to the type, not to `relabeler`.
    ///
    /// Whatever `relabeler` needs to reach the objects (`getattr` on them,
    /// `search` on the directories above them) is still granted separately.
    ///
    /// # Panics
    ///
    /// When `from` and `to` are the same: that changes nothing.
    pub(crate) fn relabel(
        relabeler: Domain,
        from: impl Into<Target>,
        to: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let from = from.into();
        let to = to.into();
        assert!(from != to, "{relabeler} relabels {from} to itself");

        let classes: [(ObjectClass, Permission, Permission); 7] = [
            (
                ObjectClass::File,
                FilePermissions::RelabelFrom.into(),
                FilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::Dir,
                DirPermissions::RelabelFrom.into(),
                DirPermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::LnkFile,
                LnkFilePermissions::RelabelFrom.into(),
                LnkFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::ChrFile,
                ChrFilePermissions::RelabelFrom.into(),
                ChrFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::BlkFile,
                BlkFilePermissions::RelabelFrom.into(),
                BlkFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::SockFile,
                SockFilePermissions::RelabelFrom.into(),
                SockFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::FifoFile,
                FifoFilePermissions::RelabelFrom.into(),
                FifoFilePermissions::RelabelTo.into(),
            ),
        ];

        classes
            .into_iter()
            .flat_map(|(class, relabel_from, relabel_to)| {
                [
                    EntityStatement::Allow {
                        source: relabeler.into(),
                        target: from,
                        class,
                        permissions: BTreeSet::from([relabel_from]),
                    },
                    EntityStatement::Allow {
                        source: relabeler.into(),
                        target: to,
                        class,
                        permissions: BTreeSet::from([relabel_to]),
                    },
                ]
            })
            .collect()
    }

    /// `statements`, in force only while `boolean` is on.
    ///
    /// # Panics
    ///
    /// When `statements` is empty, or holds another boolean conditional: CIL
    /// does not let them nest.
    pub(crate) fn boolean_if(
        boolean: PolicyBoolean,
        statements: impl IntoIterator<Item = EntityStatement>,
    ) -> EntityStatement {
        let true_statements: Vec<EntityStatement> = statements.into_iter().collect();
        assert!(
            !true_statements.is_empty(),
            "booleanif {boolean} conditions no statements"
        );
        assert_no_nested_boolean_if(boolean, &true_statements);

        EntityStatement::BooleanIf {
            boolean,
            true_statements,
            false_statements: vec![],
        }
    }

    /// `true_statements` in force while `boolean` is on, and
    /// `false_statements` while it is off.
    ///
    /// # Panics
    ///
    /// When either branch is empty (use [`EntityStatement::boolean_if`] for a
    /// conditional with no false branch), or holds another boolean
    /// conditional: CIL does not let them nest.
    pub(crate) fn boolean_if_else(
        boolean: PolicyBoolean,
        true_statements: impl IntoIterator<Item = EntityStatement>,
        false_statements: impl IntoIterator<Item = EntityStatement>,
    ) -> EntityStatement {
        let true_statements: Vec<EntityStatement> = true_statements.into_iter().collect();
        let false_statements: Vec<EntityStatement> = false_statements.into_iter().collect();
        assert!(
            !true_statements.is_empty(),
            "booleanif {boolean} conditions no statements while on"
        );
        assert!(
            !false_statements.is_empty(),
            "booleanif {boolean} conditions no statements while off"
        );
        assert_no_nested_boolean_if(boolean, &true_statements);
        assert_no_nested_boolean_if(boolean, &false_statements);

        EntityStatement::BooleanIf {
            boolean,
            true_statements,
            false_statements,
        }
    }
}

/// Panics when `statements`, a branch of a conditional on `boolean`, holds
/// another boolean conditional: CIL does not let them nest.
fn assert_no_nested_boolean_if(boolean: PolicyBoolean, statements: &[EntityStatement]) {
    assert!(
        !statements
            .iter()
            .any(|statement| matches!(statement, EntityStatement::BooleanIf { .. })),
        "booleanif {boolean} nests another booleanif"
    );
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
                true_statements,
                false_statements,
            } => vec![CILStatement::BooleanIf {
                boolean: *boolean,
                true_statements: true_statements
                    .iter()
                    .flat_map(CompileCILRules::rules)
                    .collect(),
                false_statements: false_statements
                    .iter()
                    .flat_map(CompileCILRules::rules)
                    .collect(),
            }],
        }
    }
}

/// The `create` permission of `class`, for the classes of objects created
/// under a name in a directory. `None` for every other class.
fn create_permission(class: ObjectClass) -> Option<Permission> {
    Some(match class {
        ObjectClass::File => FilePermissions::Create.into(),
        ObjectClass::Dir => DirPermissions::Create.into(),
        ObjectClass::LnkFile => LnkFilePermissions::Create.into(),
        ObjectClass::ChrFile => ChrFilePermissions::Create.into(),
        ObjectClass::BlkFile => BlkFilePermissions::Create.into(),
        ObjectClass::SockFile => SockFilePermissions::Create.into(),
        ObjectClass::FifoFile => FifoFilePermissions::Create.into(),
        _ => return None,
    })
}
