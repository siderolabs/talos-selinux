//! Services shipped by Talos system extensions.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::statement::EntityStatement,
};

/// A service shipped by a system extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ExtensionEntity {
    /// tailscaled, from the `tailscale` extension.
    Tailscaled,
    /// cloudflared, from the `cloudflared` extension.
    Cloudflared,
}

/// The statements an extension service contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtensionEntityDefinition {
    entity: ExtensionEntity,
    statements: Vec<EntityStatement>,
}

impl ExtensionEntityDefinition {
    /// The extension service this definition belongs to.
    pub(crate) fn entity(&self) -> ExtensionEntity {
        self.entity
    }
}

impl CompileCILRules for ExtensionEntityDefinition {
    /// The statements this extension service contributes.
    fn rules(&self) -> Vec<CILStatement> {
        self.statements
            .iter()
            .flat_map(CompileCILRules::rules)
            .collect()
    }
}

impl ExtensionEntity {
    /// The statements this extension service contributes.
    pub(crate) fn definition(self) -> ExtensionEntityDefinition {
        match self {
            ExtensionEntity::Tailscaled => ExtensionEntityDefinition {
                entity: self,
                statements: vec![],
            },
            ExtensionEntity::Cloudflared => ExtensionEntityDefinition {
                entity: self,
                statements: vec![],
            },
        }
    }
}
