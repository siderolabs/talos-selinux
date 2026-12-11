//! soci-snapshotter-grpc, from the `soci-snapshotter` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// soci-snapshotter-grpc, from the `soci-snapshotter` extension.
pub(super) struct SociSnapshotter;

impl Entity for SociSnapshotter {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
