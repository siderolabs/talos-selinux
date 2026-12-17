// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The privileges bucket: the capabilities an entity holds.

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Capabilities, or creating user namespaces. A rule of
/// [`EntityPolicy::privileges`](super::EntityPolicy::privileges).
///
/// These are checked against the process's own domain, so every privilege
/// targets `self`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Privilege(Grant);

impl Privilege {
    /// `source` granted `permissions` on itself: capabilities, in the initial
    /// user namespace (`capability`, `capability2`) or any other
    /// (`cap_userns`, `cap2_userns`), or creating user namespaces.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Privileges`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        permissions: impl IntoIterator<Item = P>,
    ) -> Privilege {
        Privilege(Grant::new(
            Bucket::Privileges,
            source,
            Target::SelfDomain,
            permissions,
        ))
    }
}

impl Rule for Privilege {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
