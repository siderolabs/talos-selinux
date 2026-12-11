//! zfs-service, from the `zfs` extension.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// zfs-service, from the `zfs` extension.
pub(super) struct ZfsService;

impl Entity for ZfsService {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
