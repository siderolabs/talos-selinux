// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! SELinux roles, and the domains each one may be used with.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules, Source},
    domains::{composites::CompositeDomain, domain::Domain},
    object::PolicyObject,
};

/// A role in the Talos SELinux policy.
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

impl PolicyObject for Role {
    type Definition = RoleDefinition;

    /// The domains this role may be used with.
    fn definition(self) -> RoleDefinition {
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
                domains: HashSet::from([Source::CompositeDomain(
                    CompositeDomain::AnyProcessDomain,
                )]),
            },
        }
    }
}
