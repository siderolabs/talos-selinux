use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `process2` object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Process2Permissions {
    NnpTransition,
    NoSuidTransition,
}

impl Display for Process2Permissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Process2Permissions::NnpTransition => write!(f, "nnp_transition"),
            Process2Permissions::NoSuidTransition => write!(f, "nosuid_transition"),
        }
    }
}

impl PermissionSet for Process2Permissions {
    const CLASS: ObjectClass = ObjectClass::Process2;
}
