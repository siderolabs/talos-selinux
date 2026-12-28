// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! SELinux roles, and the domains each one may be used with.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules, Source},
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    object::PolicyObject,
};

use self::RoleDefinition as Def;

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

impl CompileCILRules for RoleDefinition {
    /// The statements that declare this role and the domains it may be used with.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::Role { role: self.role }];

        rules.extend(
            D::iter()
                .map(Source::Domain)
                .chain(CD::iter().map(Source::CompositeDomain))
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
    fn definition(self) -> Def {
        match self {
            Role::Object => Def {
                role: self,
                domains: D::iter()
                    .filter(|domain| !domain.definition().is_process())
                    .map(Source::Domain)
                    .collect(),
            },
            Role::System => Def {
                role: self,
                domains: D::iter()
                    .filter(|domain| domain.definition().is_process())
                    .map(Source::Domain)
                    .collect(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Process domains are bound to the system role alone, and every other
    /// domain to the object role alone.
    #[test]
    fn roles_split_domains_by_process() {
        let system = Role::System.definition().domains;
        let object = Role::Object.definition().domains;

        for domain in D::iter() {
            let is_process = domain.definition().is_process();
            let domain = Source::Domain(domain);

            assert_eq!(system.contains(&domain), is_process, "{domain}");
            assert_eq!(object.contains(&domain), !is_process, "{domain}");
        }
    }

    /// Every role's definition builds without panicking.
    #[test]
    fn every_role_builds() {
        for role in Role::iter() {
            role.definition();
        }
    }

    /// Every role's definition compiles to CIL without panicking.
    #[test]
    fn every_role_compiles() {
        for role in Role::iter() {
            role.definition().rules();
        }
    }
}
