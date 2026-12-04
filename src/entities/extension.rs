//! Services shipped by Talos system extensions.

use strum::EnumIter;

use crate::cil::{CILStatement, CompileCILRules};

/// A service shipped by a system extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ExtensionEntity {
    /// tailscaled, from the `tailscale` extension.
    Tailscaled,
    /// cloudflared, from the `cloudflared` extension.
    Cloudflared,
}

impl CompileCILRules for ExtensionEntity {
    fn rules(&self) -> Vec<CILStatement> {
        match self {
            ExtensionEntity::Tailscaled => vec![],
            ExtensionEntity::Cloudflared => vec![],
        }
    }
}
