//! nfs-server, from the `nfs-server` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// nfs-server, from the `nfs-server` extension.
pub(super) struct NfsServer;

impl Entity for NfsServer {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
