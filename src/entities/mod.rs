//! Entities: the system services and extensions the policy confines.

use strum::IntoEnumIterator;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{extension::ExtensionEntity, system::SystemEntity},
};

pub(crate) mod extension;
pub(crate) mod system;

/// Something running on a Talos node that the policy confines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Entity {
    /// A service that ships with Talos.
    System(SystemEntity),
    /// A service shipped by a system extension.
    Extension(ExtensionEntity),
}

impl Entity {
    /// Every entity: the system services, then the extensions.
    pub(crate) fn all() -> impl Iterator<Item = Entity> {
        SystemEntity::iter()
            .map(Entity::System)
            .chain(ExtensionEntity::iter().map(Entity::Extension))
    }
}

impl CompileCILRules for Entity {
    fn rules(&self) -> Vec<CILStatement> {
        match self {
            Entity::System(entity) => entity.rules(),
            Entity::Extension(entity) => entity.rules(),
        }
    }
}
