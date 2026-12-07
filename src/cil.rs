use std::{collections::HashSet, fmt::Display};

use crate::{
    classes::{ObjectClass, PermissionSet},
    domains::{composites::CompositeDomain, domain::Domain},
    features::files::FileKind,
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
    /// A composite domain (a type attribute in Selinux terminology)
    CompositeDomain(CompositeDomain),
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

/// A policy statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CILStatement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Domain,
        target: Target,
        class: ObjectClass,
        /// Permission names, as they appear in CIL.
        permissions: Vec<String>,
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
    /// Labels files of `kind` whose path matches `path` with the context
    /// `user:role:domain`, at `systemLow`.
    FileCon {
        /// The path, as a regular expression matched against the whole path.
        path: &'static str,
        kind: FileKind,
        user: User,
        role: Role,
        domain: Domain,
    },
    /// Declares `sid`.
    Sid { sid: Sid },
    /// Labels `sid` with the context `user:role:domain`, at `systemLow`.
    SidContext {
        sid: Sid,
        user: User,
        role: Role,
        domain: Domain,
    },
    /// Numbers `sids` by position, as the kernel expects them.
    SidOrder { sids: Vec<Sid> },
}

impl CILStatement {
    /// An allow rule granting `permissions` on their own class, listed in the
    /// order the class defines them.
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
            source,
            target,
            class: P::CLASS,
            permissions: P::iter()
                .filter(|p| permissions.contains(p))
                .map(|p| p.to_string())
                .collect(),
        })
    }
}

impl Display for CILStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CILStatement::Allow {
                source,
                target,
                class,
                permissions,
            } => write!(
                f,
                "(allow {source} {target} ({class} ({})))",
                permissions.join(" ")
            ),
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
            CILStatement::FileCon {
                path,
                kind,
                user,
                role,
                domain,
            } => write!(
                f,
                "(filecon \"{path}\" {kind} ({user} {role} {domain} (systemLow systemLow)))"
            ),
            CILStatement::Sid { sid } => write!(f, "(sid {sid})"),
            CILStatement::SidContext {
                sid,
                user,
                role,
                domain,
            } => write!(
                f,
                "(sidcontext {sid} ({user} {role} {domain} (systemLow systemLow)))"
            ),
            CILStatement::SidOrder { sids } => write!(
                f,
                "(sidorder ({}))",
                sids.iter()
                    .map(|sid| sid.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        }
    }
}
