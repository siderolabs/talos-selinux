//! cloudflared, from the `cloudflared` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// cloudflared, from the `cloudflared` extension.
pub(super) struct Cloudflared;

impl Entity for Cloudflared {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
