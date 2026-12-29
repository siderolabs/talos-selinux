// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The full policy document.

use std::collections::BTreeSet;

use strum::IntoEnumIterator;

use crate::{
    booleans::{BooleanDefinition, PolicyBoolean},
    cil::{CILStatement, CompileCILRules, HandleUnknown},
    classes::ObjectClass,
    config::PolicyConfig,
    domains::{
        composites::{CompositeDomain, CompositeDomainDefinition},
        domain::{Domain, DomainDefinition},
    },
    entities::{
        composites::{CompositeEntity, CompositeEntityDefinition},
        extension::{ExtensionEntity, ExtensionEntityDefinition},
        policy_features::{PolicyFeatureEntity, PolicyFeatureEntityDefinition},
        system::{SystemEntity, SystemEntityDefinition},
    },
    filesystems::{Filesystem, FilesystemDefinition},
    mcs::{Category, CategoryDefinition},
    mls::{Level, LevelDefinition, Sensitivity},
    object::PolicyObject,
    policycaps::PolicyCapability,
    rbac::{
        roles::{Role, RoleDefinition},
        users::{User, UserDefinition},
    },
    sids::{Sid, SidDefinition},
};

/// The full policy document
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SELinuxPolicy {
    /// What the kernel does about the classes and permissions it has that the
    /// policy does not define.
    handle_unknown: HandleUnknown,
    /// The policy capabilities this policy enables. The rest stay off.
    policy_capabilities: BTreeSet<PolicyCapability>,
    sensitivities: Vec<Sensitivity>,
    categories: Vec<CategoryDefinition>,
    levels: Vec<LevelDefinition>,
    users: Vec<UserDefinition>,
    roles: Vec<RoleDefinition>,
    composites: Vec<CompositeDomainDefinition>,
    domains: Vec<DomainDefinition>,
    filesystems: Vec<FilesystemDefinition>,
    sids: Vec<SidDefinition>,
    booleans: Vec<BooleanDefinition>,
    /// Rules shared by every domain of a composite domain.
    composite_entities: Vec<CompositeEntityDefinition>,
    /// Rules defining behavior for internal Talos services.
    system_entities: Vec<SystemEntityDefinition>,
    /// The system extension services the policy covers, as configured.
    extension_entities: Vec<ExtensionEntityDefinition>,
    /// The policy features the policy grants, as configured.
    policy_feature_entities: Vec<PolicyFeatureEntityDefinition>,
}

impl SELinuxPolicy {
    /// A complete policy document.
    pub(crate) fn new(config: &PolicyConfig) -> Self {
        SELinuxPolicy {
            handle_unknown: HandleUnknown::Deny,
            policy_capabilities: BTreeSet::from([
                PolicyCapability::OpenPerms,
                PolicyCapability::ExtendedSocketClass,
                PolicyCapability::CgroupSeclabel,
                PolicyCapability::NnpNosuidTransition,
                PolicyCapability::GenfsSeclabelSymlinks,
                PolicyCapability::IoctlSkipCloexec,
                PolicyCapability::UserspaceInitialContext,
                PolicyCapability::MemfdClass,
                PolicyCapability::BpfTokenPerms,
            ]),
            sensitivities: Sensitivity::iter().collect(),
            categories: Category::iter().map(Category::definition).collect(),
            levels: Level::iter().map(Level::definition).collect(),
            users: User::iter().map(User::definition).collect(),
            roles: Role::iter().map(Role::definition).collect(),
            composites: CompositeDomain::iter()
                .map(CompositeDomain::definition)
                .collect(),
            domains: Domain::iter().map(Domain::definition).collect(),
            filesystems: Filesystem::iter().map(Filesystem::definition).collect(),
            sids: Sid::iter().map(Sid::definition).collect(),
            booleans: PolicyBoolean::iter()
                .map(PolicyBoolean::definition)
                .collect(),
            composite_entities: CompositeEntity::iter()
                .map(CompositeEntity::definition)
                .collect(),
            system_entities: SystemEntity::iter().map(SystemEntity::definition).collect(),
            extension_entities: config
                .extensions
                .iter()
                .copied()
                .map(ExtensionEntity::definition)
                .collect(),
            policy_feature_entities: config
                .policy_features
                .iter()
                .copied()
                .map(PolicyFeatureEntity::definition)
                .collect(),
        }
    }
}

impl Default for SELinuxPolicy {
    /// A policy with every extension service and policy feature.
    fn default() -> Self {
        SELinuxPolicy::new(&PolicyConfig::default())
    }
}

impl CompileCILRules for SELinuxPolicy {
    /// The statements of every definition in the policy.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = Vec::new();

        // Every class is declared, used or not. CIL only needs the ones rules
        // refer to; declaring them all keeps the policy in step with the
        // kernel's classmap. The order is `ObjectClass`'s declaration order.
        rules.extend(ObjectClass::iter().map(|class| CILStatement::Class {
            class,
            permissions: class.into(),
        }));
        rules.push(CILStatement::ClassOrder {
            classes: ObjectClass::iter().collect(),
        });
        rules.push(CILStatement::HandleUnknown {
            action: self.handle_unknown,
        });
        rules.extend(
            self.policy_capabilities
                .iter()
                .map(|&capability| CILStatement::PolicyCap { capability }),
        );
        rules.push(CILStatement::Mls { enabled: true });
        rules.extend(
            self.sensitivities
                .iter()
                .map(|&sensitivity| CILStatement::Sensitivity { sensitivity }),
        );
        // The order comes from `Sensitivity`'s declaration order.
        rules.push(CILStatement::SensitivityOrder {
            sensitivities: self.sensitivities.clone(),
        });
        rules.extend(self.categories.iter().flat_map(CompileCILRules::rules));
        // The order comes from the categories' numbers.
        rules.push(CILStatement::CategoryOrder {
            categories: self
                .categories
                .iter()
                .map(CategoryDefinition::category)
                .collect(),
        });
        rules.extend(self.levels.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.roles.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.users.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.composites.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.domains.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.filesystems.iter().flat_map(CompileCILRules::rules));
        rules.extend(self.sids.iter().flat_map(CompileCILRules::rules));
        // The kernel numbers SIDs by their position here, so the order comes
        // from the numbers `Sid` assigns.
        let mut sids: Vec<Sid> = self.sids.iter().map(SidDefinition::sid).collect();
        sids.sort_by_key(|sid| sid.number());
        rules.push(CILStatement::SidOrder { sids });
        rules.extend(self.booleans.iter().flat_map(CompileCILRules::rules));
        rules.extend(
            self.composite_entities
                .iter()
                .flat_map(CompileCILRules::rules),
        );
        rules.extend(self.system_entities.iter().flat_map(CompileCILRules::rules));
        rules.extend(
            self.extension_entities
                .iter()
                .flat_map(CompileCILRules::rules),
        );
        rules.extend(
            self.policy_feature_entities
                .iter()
                .flat_map(CompileCILRules::rules),
        );

        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy with every extension service and policy feature compiles to
    /// CIL without panicking.
    #[test]
    fn full_policy_compiles() {
        assert!(!SELinuxPolicy::default().rules().is_empty());
    }

    /// The policy with no extension services or policy features compiles to
    /// CIL without panicking.
    #[test]
    fn minimal_policy_compiles() {
        let config = PolicyConfig {
            extensions: BTreeSet::new(),
            policy_features: BTreeSet::new(),
        };

        assert!(!SELinuxPolicy::new(&config).rules().is_empty());
    }
}
