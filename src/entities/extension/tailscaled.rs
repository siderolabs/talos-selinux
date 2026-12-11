//! tailscaled, from the `tailscale` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// tailscaled, from the `tailscale` extension.
pub(super) struct Tailscaled;

impl Entity for Tailscaled {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
