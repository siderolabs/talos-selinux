//! iscsid, from the `iscsi-tools` extension.

use crate::entities::{Entity, statement::EntityStatement};

/// iscsid, from the `iscsi-tools` extension.
pub(super) struct Iscsid;

impl Entity for Iscsid {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![]
    }
}
