//! rpc.statd, from the `nfs-utils` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// rpc.statd, from the `nfs-utils` extension.
pub(super) struct RpcStatd;

impl Entity for RpcStatd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
