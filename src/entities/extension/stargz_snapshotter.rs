//! containerd-stargz-grpc, from the `stargz-snapshotter` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// containerd-stargz-grpc, from the `stargz-snapshotter` extension.
pub(super) struct StargzSnapshotter;

impl Entity for StargzSnapshotter {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
