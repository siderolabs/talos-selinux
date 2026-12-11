//! apid, trustd, the installer and the debug container.

use crate::entities::{Entity, statement::EntityStatement as ES};

/// apid, trustd, the installer and the debug container.
pub(super) struct SystemContainers;

impl Entity for SystemContainers {
    fn statements(&self) -> Vec<ES> {
        vec![]
    }
}
