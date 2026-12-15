// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The full policy document.

use std::collections::BTreeSet;

use strum::IntoEnumIterator;

use crate::{
    booleans::{Boolean, BooleanDefinition},
    cil::{CILStatement, CompileCILRules, HandleUnknown},
    classes::ObjectClass,
    domains::{
        composites::{CompositeDomain, CompositeDomainDefinition},
        domain::{Domain, DomainDefinition},
    },
    entities::{
        extension::{ExtensionEntity, ExtensionEntityDefinition},
        pod_features::{PodFeatureEntity, PodFeatureEntityDefinition},
        system::{SystemEntity, SystemEntityDefinition},
    },
    filesystems::{Filesystem, FilesystemDefinition},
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
pub(crate) struct Policy {
    /// What the kernel does about the classes and permissions it has that the
    /// policy does not define.
    handle_unknown: HandleUnknown,
    /// The policy capabilities this policy enables. The rest stay off.
    policy_capabilities: BTreeSet<PolicyCapability>,
    sensitivities: Vec<Sensitivity>,
    levels: Vec<LevelDefinition>,
    users: Vec<UserDefinition>,
    roles: Vec<RoleDefinition>,
    composites: Vec<CompositeDomainDefinition>,
    domains: Vec<DomainDefinition>,
    filesystems: Vec<FilesystemDefinition>,
    sids: Vec<SidDefinition>,
    booleans: Vec<BooleanDefinition>,
    system_entities: Vec<SystemEntityDefinition>,
    /// The system extension services the policy covers. For now, every one.
    extension_entities: Vec<ExtensionEntityDefinition>,
    /// The pod features the policy grants. For now, every one.
    pod_feature_entities: Vec<PodFeatureEntityDefinition>,
}

impl Policy {
    /// A complete policy document.
    pub(crate) fn new() -> Self {
        Policy {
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
            levels: Level::iter().map(Level::definition).collect(),
            users: User::iter().map(User::definition).collect(),
            roles: Role::iter().map(Role::definition).collect(),
            composites: CompositeDomain::iter()
                .map(CompositeDomain::definition)
                .collect(),
            domains: Domain::iter().map(Domain::definition).collect(),
            filesystems: Filesystem::iter().map(Filesystem::definition).collect(),
            sids: Sid::iter().map(Sid::definition).collect(),
            booleans: Boolean::iter().map(Boolean::definition).collect(),
            system_entities: SystemEntity::iter().map(SystemEntity::definition).collect(),
            // TODO: take the set of extensions from a config input.
            extension_entities: ExtensionEntity::iter()
                .map(ExtensionEntity::definition)
                .collect(),
            // TODO: take the set of pod features from a config input.
            pod_feature_entities: PodFeatureEntity::iter()
                .map(PodFeatureEntity::definition)
                .collect(),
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
        rules.extend(self.system_entities.iter().flat_map(CompileCILRules::rules));
        rules.extend(
            self.extension_entities
                .iter()
                .flat_map(CompileCILRules::rules),
        );
        rules.extend(
            self.pod_feature_entities
                .iter()
                .flat_map(CompileCILRules::rules),
        );

        rules
    }
}
