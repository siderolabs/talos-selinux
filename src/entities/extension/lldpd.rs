//! lldpd, from the `lldpd` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// lldpd, from the `lldpd` extension.
pub(super) struct Lldpd;

impl Entity for Lldpd {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
