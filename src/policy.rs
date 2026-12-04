//! The full policy document.

use strum::IntoEnumIterator;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::{
        composites::{CompositeDefinition, CompositeDomain},
        domain::{Domain, DomainDefinition},
    },
    entities::Entity,
    rbac::{
        roles::{Role, RoleDefinition},
        users::{User, UserDefinition},
    },
};

/// The full policy document: the definition of every user, role, composite
/// domain and domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    users: Vec<UserDefinition>,
    roles: Vec<RoleDefinition>,
    composites: Vec<CompositeDefinition>,
    domains: Vec<DomainDefinition>,
}

impl Policy {
    /// The policy made of every defined user, role, composite domain and domain.
    pub(crate) fn new() -> Self {
        Policy {
            users: User::iter().map(User::definition).collect(),
            roles: Role::iter().map(Role::definition).collect(),
            composites: CompositeDomain::iter()
                .map(CompositeDomain::definition)
                .collect(),
            domains: Domain::iter().map(Domain::definition).collect(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Policy::new()
    }
}

impl CompileCILRules for Policy {
    /// The statements of every definition in the policy.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = Vec::new();

        rules.extend(self.roles.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.users.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.composites.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.domains.iter().flat_map(CompileCILRules::rules));

        rules
    }
}
