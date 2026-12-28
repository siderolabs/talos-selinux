// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::{
    collections::{BTreeSet, HashSet},
    fmt::Display,
};

use strum::EnumDiscriminants;

use crate::{
    booleans::PolicyBoolean,
    classes::{ObjectClass, Permission, PermissionSet},
    domains::{
        composites::CompositeDomain,
        domain::{Domain, FileKind},
    },
    filesystems::{Filesystem, FsUse},
    mcs::Category,
    mls::{Level, LevelRange, Sensitivity},
    policycaps::PolicyCapability,
    rbac::{roles::Role, users::User},
    sids::Sid,
};

/// Something that compiles down to CIL statements.
pub(crate) trait CompileCILRules {
    /// The CIL statements this compiles to.
    fn rules(&self) -> Vec<CILStatement>;
}

/// The source of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    /// A domain.
    Domain(Domain),
    /// A composite domain (a type attribute in Selinux terminology)
    CompositeDomain(CompositeDomain),
}

impl From<Domain> for Source {
    fn from(value: Domain) -> Self {
        Source::Domain(value)
    }
}

impl From<CompositeDomain> for Source {
    fn from(value: CompositeDomain) -> Self {
        Source::CompositeDomain(value)
    }
}

impl Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Domain(domain) => domain.fmt(f),
            Source::CompositeDomain(composite_domain) => composite_domain.fmt(f),
        }
    }
}

/// The target of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Target {
    /// The source domain itself (`self` in CIL).
    SelfDomain,
    /// Another domain.
    Domain(Domain),
    /// A composite domain (a type attribute in Selinux terminology).
    CompositeDomain(CompositeDomain),
}

impl From<Domain> for Target {
    fn from(value: Domain) -> Self {
        Target::Domain(value)
    }
}

impl From<CompositeDomain> for Target {
    fn from(value: CompositeDomain) -> Self {
        Target::CompositeDomain(value)
    }
}

impl Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::SelfDomain => write!(f, "self"),
            Target::Domain(domain) => domain.fmt(f),
            Target::CompositeDomain(composite_domain) => composite_domain.fmt(f),
        }
    }
}

/// What the kernel does about the classes and permissions it has that the
/// policy does not define.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum HandleUnknown {
    /// Grant them.
    #[allow(unused)]
    Allow,
    /// Deny them.
    Deny,
    /// Refuse to load the policy.
    #[allow(unused)]
    Reject,
}

impl Display for HandleUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandleUnknown::Allow => write!(f, "allow"),
            HandleUnknown::Deny => write!(f, "deny"),
            HandleUnknown::Reject => write!(f, "reject"),
        }
    }
}

/// A policy statement.
#[derive(Debug, Clone, PartialEq, Eq, EnumDiscriminants)]
#[strum_discriminants(name(CILStatementKind))]
pub(crate) enum CILStatement {
    /// Declares `class` with its `permissions`.
    Class {
        class: ObjectClass,
        /// The permissions of `class`, in the order the class defines them.
        permissions: Vec<Permission>,
    },
    /// Numbers `classes` by position.
    ClassOrder { classes: Vec<ObjectClass> },
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Source,
        target: Target,
        class: ObjectClass,
        /// Permissions of `class`.
        permissions: BTreeSet<Permission>,
    },
    /// Labels objects of `class` that `source` creates from objects of `target`
    /// with the type of `result`. For the `process` class, `target` is the
    /// executable and `result` the domain the new process runs in.
    TypeTransition {
        source: Domain,
        target: Domain,
        class: ObjectClass,
        result: Domain,
    },
    /// Declares the type of `domain`.
    Type { domain: Domain },
    /// Declares the type attribute of `attribute`.
    TypeAttribute { attribute: CompositeDomain },
    /// Puts `domains` in the type attribute of `attribute`.
    TypeAttributeSet {
        attribute: CompositeDomain,
        domains: Vec<Domain>,
    },
    /// Declares `role`.
    Role { role: Role },
    /// Lets `role` be used with `domain`.
    RoleType { role: Role, domain: Source },
    /// Declares `user`.
    User { user: User },
    /// Lets `user` take on `role`.
    UserRole { user: User, role: Role },
    /// Sets the level `user` gets by default.
    UserLevel { user: User, level: Level },
    /// Sets the levels `user` may be used at.
    UserRange { user: User, range: LevelRange },
    /// Turns multi-level security on or off.
    Mls { enabled: bool },
    /// Sets what the kernel does about the classes and permissions it has that
    /// the policy does not define.
    HandleUnknown { action: HandleUnknown },
    /// Enables `capability`.
    PolicyCap { capability: PolicyCapability },
    /// Declares `sensitivity`.
    Sensitivity { sensitivity: Sensitivity },
    /// Orders `sensitivities` by position, from lowest to highest.
    SensitivityOrder { sensitivities: Vec<Sensitivity> },
    /// Declares `category`.
    Category { category: Category },
    /// Orders `categories` by position.
    CategoryOrder { categories: Vec<Category> },
    /// Declares `level` as `sensitivity`, with no categories.
    Level {
        level: Level,
        sensitivity: Sensitivity,
    },
    /// Labels files of `kind` whose path matches `path` with the context
    /// `user:role:domain:range`.
    FileCon {
        /// The path, as a regular expression matched against the whole path.
        path: &'static str,
        kind: FileKind,
        user: User,
        role: Role,
        domain: Domain,
        range: LevelRange,
    },
    /// Labels `filesystem` with the context `user:role:domain:range`, and has
    /// the files on it labelled by `behaviour`.
    FsUse {
        behaviour: FsUse,
        filesystem: Filesystem,
        user: User,
        role: Role,
        domain: Domain,
        range: LevelRange,
    },
    /// Labels the files of `filesystem` under `path` with the context
    /// `user:role:domain:range`, for filesystems with no labelling behaviour
    /// of their own.
    GenFsCon {
        filesystem: Filesystem,
        /// The path prefix, relative to the filesystem's root.
        path: &'static str,
        user: User,
        role: Role,
        domain: Domain,
        range: LevelRange,
    },
    /// Declares `sid`.
    Sid { sid: Sid },
    /// Labels `sid` with the context `user:role:domain:range`.
    SidContext {
        sid: Sid,
        user: User,
        role: Role,
        domain: Domain,
        range: LevelRange,
    },
    /// Numbers `sids` by position, as the kernel expects them.
    SidOrder { sids: Vec<Sid> },
    /// Declares `boolean`, starting in the `default` state.
    Boolean {
        boolean: PolicyBoolean,
        default: bool,
    },
    /// Puts `true_statements` in force while `boolean` is on, and
    /// `false_statements` while it is off. An empty `false_statements` leaves
    /// out the false branch.
    ///
    /// CIL limits what these may be (allow and type transition rules among
    /// them) and does not let them nest.
    BooleanIf {
        boolean: PolicyBoolean,
        true_statements: Vec<CILStatement>,
        false_statements: Vec<CILStatement>,
    },
}

impl CILStatement {
    /// An allow rule granting `permissions` on their own class.
    ///
    /// Returns `None` when `permissions` is empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: Domain,
        target: Target,
        permissions: &HashSet<P>,
    ) -> Option<CILStatement> {
        if permissions.is_empty() {
            return None;
        }

        Some(CILStatement::Allow {
            source: source.into(),
            target,
            class: P::CLASS,
            permissions: permissions.iter().copied().map(Into::into).collect(),
        })
    }
}

/// The CIL names of `permissions`, space separated, in iteration order.
fn names<'a>(permissions: impl IntoIterator<Item = &'a Permission>) -> String {
    permissions
        .into_iter()
        .map(|permission| permission.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

impl Display for CILStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CILStatement::Class { class, permissions } => {
                write!(f, "(class {class} ({}))", names(permissions))
            }
            CILStatement::ClassOrder { classes } => write!(
                f,
                "(classorder ({}))",
                classes
                    .iter()
                    .map(|class| class.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            CILStatement::Allow {
                source,
                target,
                class,
                permissions,
            } => write!(
                f,
                "(allow {source} {target} ({class} ({})))",
                names(permissions)
            ),
            CILStatement::TypeTransition {
                source,
                target,
                class,
                result,
            } => write!(f, "(typetransition {source} {target} {class} {result})"),
            CILStatement::Type { domain } => write!(f, "(type {domain})"),
            CILStatement::TypeAttribute { attribute } => write!(f, "(typeattribute {attribute})"),
            CILStatement::TypeAttributeSet { attribute, domains } => write!(
                f,
                "(typeattributeset {attribute} ({}))",
                domains
                    .iter()
                    .map(|domain| domain.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            CILStatement::Role { role } => write!(f, "(role {role})"),
            CILStatement::RoleType { role, domain } => write!(f, "(roletype {role} {domain})"),
            CILStatement::User { user } => write!(f, "(user {user})"),
            CILStatement::UserRole { user, role } => write!(f, "(userrole {user} {role})"),
            CILStatement::UserLevel { user, level } => write!(f, "(userlevel {user} {level})"),
            CILStatement::UserRange { user, range } => write!(f, "(userrange {user} {range})"),
            CILStatement::Mls { enabled } => write!(f, "(mls {enabled})"),
            CILStatement::HandleUnknown { action } => write!(f, "(handleunknown {action})"),
            CILStatement::PolicyCap { capability } => write!(f, "(policycap {capability})"),
            CILStatement::Sensitivity { sensitivity } => write!(f, "(sensitivity {sensitivity})"),
            CILStatement::SensitivityOrder { sensitivities } => write!(
                f,
                "(sensitivityorder ({}))",
                sensitivities
                    .iter()
                    .map(|sensitivity| sensitivity.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            CILStatement::Category { category } => write!(f, "(category {category})"),
            CILStatement::CategoryOrder { categories } => write!(
                f,
                "(categoryorder ({}))",
                categories
                    .iter()
                    .map(|category| category.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            CILStatement::Level { level, sensitivity } => {
                write!(f, "(level {level} ({sensitivity}))")
            }
            CILStatement::FileCon {
                path,
                kind,
                user,
                role,
                domain,
                range,
            } => write!(
                f,
                "(filecon \"{path}\" {kind} ({user} {role} {domain} {range}))"
            ),
            CILStatement::FsUse {
                behaviour,
                filesystem,
                user,
                role,
                domain,
                range,
            } => write!(
                f,
                "(fsuse {behaviour} {filesystem} ({user} {role} {domain} {range}))"
            ),
            CILStatement::GenFsCon {
                filesystem,
                path,
                user,
                role,
                domain,
                range,
            } => write!(
                f,
                "(genfscon {filesystem} \"{path}\" ({user} {role} {domain} {range}))"
            ),
            CILStatement::Sid { sid } => write!(f, "(sid {sid})"),
            CILStatement::SidContext {
                sid,
                user,
                role,
                domain,
                range,
            } => write!(f, "(sidcontext {sid} ({user} {role} {domain} {range}))"),
            CILStatement::SidOrder { sids } => write!(
                f,
                "(sidorder ({}))",
                sids.iter()
                    .map(|sid| sid.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            CILStatement::Boolean { boolean, default } => {
                write!(f, "(boolean {boolean} {default})")
            }
            CILStatement::BooleanIf {
                boolean,
                true_statements,
                false_statements,
            } => {
                write!(
                    f,
                    "(booleanif {boolean} (true {})",
                    statement_list(true_statements)
                )?;
                if !false_statements.is_empty() {
                    write!(f, " (false {})", statement_list(false_statements))?;
                }
                write!(f, ")")
            }
        }
    }
}

/// `statements` in CIL, space separated.
fn statement_list(statements: &[CILStatement]) -> String {
    statements
        .iter()
        .map(|statement| statement.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}
