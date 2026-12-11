//! containerd-stargz-grpc, from the `stargz-snapshotter` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// containerd-stargz-grpc, from the `stargz-snapshotter` extension.
pub(super) struct StargzSnapshotter;

impl Entity for StargzSnapshotter {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
