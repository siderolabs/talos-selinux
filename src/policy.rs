//! The full policy document.

use std::collections::BTreeSet;

use strum::IntoEnumIterator;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::{
        composites::{CompositeDomain, CompositeDomainDefinition},
        domain::{Domain, DomainDefinition},
    },
    entities::system::{SystemEntity, SystemEntityDefinition},
    rbac::{
        roles::{Role, RoleDefinition},
        users::{User, UserDefinition},
    },
    sids::{Sid, SidDefinition},
};

/// The full policy document
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    users: Vec<UserDefinition>,
    roles: Vec<RoleDefinition>,
    composites: Vec<CompositeDomainDefinition>,
    domains: Vec<DomainDefinition>,
    sids: Vec<SidDefinition>,
    system_entities: Vec<SystemEntityDefinition>,
}

impl Policy {
    /// The policy made of every defined user, role, composite domain, domain,
    /// initial SID and system service.
    pub(crate) fn new() -> Self {
        Policy {
            users: User::iter().map(User::definition).collect(),
            roles: Role::iter().map(Role::definition).collect(),
            composites: CompositeDomain::iter()
                .map(CompositeDomain::definition)
                .collect(),
            domains: Domain::iter().map(Domain::definition).collect(),
            sids: Sid::iter().map(Sid::definition).collect(),
            system_entities: SystemEntity::iter().map(SystemEntity::definition).collect(),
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
        rules.extend(self.sids.iter().flat_map(CompileCILRules::rules));
        // The order comes from `Sid`'s declaration order, not from the order
        // the definitions were collected in.
        rules.push(CILStatement::SidOrder {
            sids: self.sids.iter().map(SidDefinition::sid).collect(),
        });
        rules.extend(self.system_entities.iter().flat_map(CompileCILRules::rules));

        rules
    }
}
