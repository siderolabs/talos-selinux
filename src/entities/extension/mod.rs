//! Services shipped by Talos system extensions.
//!
//! Each one's statements are in a module of their own.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, statement::EntityStatement},
};

mod cloudflared;
mod tailscaled;

/// A service shipped by a system extension.
///
/// The statements each one contributes are declared in its own module.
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
        let statements = match self {
            ExtensionEntity::Tailscaled => tailscaled::Tailscaled.statements(),
            ExtensionEntity::Cloudflared => cloudflared::Cloudflared.statements(),
        };

        ExtensionEntityDefinition {
            entity: self,
            statements,
        }
    }
}
