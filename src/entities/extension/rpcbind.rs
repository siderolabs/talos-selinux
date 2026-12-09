//! rpcbind, from the `nfs-utils` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// rpcbind, from the `nfs-utils` extension.
pub(super) struct Rpcbind;

impl Entity for Rpcbind {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
