//! cloudflared, from the `cloudflared` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// cloudflared, from the `cloudflared` extension.
pub(super) struct Cloudflared;

impl Entity for Cloudflared {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
