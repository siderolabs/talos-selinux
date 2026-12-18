// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite permissions: named sets of permissions spanning several classes,
//! like CIL classmaps.

use std::collections::BTreeSet;

use strum::EnumIter;

use crate::{
    classes::{Permission, permissions::process::ProcessPermissions},
    object::PolicyObject,
};

use self::CompositePermissionDefinition as Def;

/// A named set of permissions spanning several classes, like a CIL classmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CompositePermission {
    /// Send any signal to a process.
    Signal,
}

/// The permissions a composite permission grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositePermissionDefinition {
    composite: CompositePermission,
    /// The permissions granted, of any class.
    permissions: BTreeSet<Permission>,
}

impl CompositePermissionDefinition {
    /// A definition for `composite` that grants nothing yet.
    fn new(composite: CompositePermission) -> CompositePermissionDefinition {
        CompositePermissionDefinition {
            composite,
            permissions: BTreeSet::new(),
        }
    }

    /// Adds `permissions` to the ones this composite grants.
    fn grant(
        mut self,
        permissions: impl IntoIterator<Item = impl Into<Permission>>,
    ) -> CompositePermissionDefinition {
        self.permissions
            .extend(permissions.into_iter().map(Into::into));
        self
    }

    /// The permissions this composite grants, ordered by class, then in the
    /// order each class defines them.
    pub(crate) fn permissions(&self) -> &BTreeSet<Permission> {
        &self.permissions
    }
}

impl PolicyObject for CompositePermission {
    type Definition = CompositePermissionDefinition;

    /// The permissions this composite grants, by class.
    fn definition(self) -> Def {
        match self {
            CompositePermission::Signal => Def::new(self).grant([
                ProcessPermissions::SigKill,
                ProcessPermissions::SigStop,
                ProcessPermissions::SigNull,
                ProcessPermissions::Signal,
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every composite permission's definition builds without panicking.
    #[test]
    fn every_composite_permission_builds() {
        for composite in CompositePermission::iter() {
            composite.definition();
        }
    }
}
