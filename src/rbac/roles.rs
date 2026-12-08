//! SELinux roles, and the domains each one may be used with.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules, Source},
    domains::{composites::CompositeDomain, domain::Domain},
};

/// A role in the Talos SELinux policy.
///
/// The domains each one may be used with are declared in [`Role::definition`].
/// The `Display` impl yields the role name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Role {
    /// The role of objects: files, sockets and the like.
    Object,
    /// The role every process runs in.
    System,
}

impl Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Role::Object => write!(f, "object_r"),
            Role::System => write!(f, "system_r"),
        }
    }
}

/// The domains a role may be used with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoleDefinition {
    role: Role,
    domains: HashSet<Source>,
}

impl RoleDefinition {
    /// The domains and composite domains this role may be used with.
    pub(crate) fn domains(&self) -> &HashSet<Source> {
        &self.domains
    }
}

impl CompileCILRules for RoleDefinition {
    /// The statements that declare this role and the domains it may be used with.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::Role { role: self.role }];

        rules.extend(
            Domain::iter()
                .map(Source::Domain)
                .chain(CompositeDomain::iter().map(Source::CompositeDomain))
                .filter(|domain| self.domains.contains(domain))
                .map(|domain| CILStatement::RoleType {
                    role: self.role,
                    domain,
                }),
        );

        rules
    }
}

impl Role {
    /// The domains this role may be used with.
    pub(crate) fn definition(self) -> RoleDefinition {
        match self {
            Role::Object => RoleDefinition {
                role: self,
                // Any type can label an object. CIL, unlike the kernel policy
                // language, does not associate `object_r` with every type on
                // its own.
                domains: Domain::iter().map(Source::Domain).collect(),
            },
            Role::System => RoleDefinition {
                role: self,
                domains: HashSet::from([Source::CompositeDomain(CompositeDomain::Any)]),
            },
        }
    }
}
