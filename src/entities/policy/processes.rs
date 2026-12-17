// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The processes bucket: what an entity does to processes, its own or other
//! domains'.

use strum::IntoEnumIterator;

use crate::{
    cil::{Source, Target},
    classes::{
        PermissionSet,
        composites::CompositePermission,
        permissions::{fd::FdPermissions, process::ProcessPermissions},
    },
    entities::statement::EntityStatement,
    object::PolicyObject,
};

use super::{Bucket, Grant, Rule};

/// Access to processes. A rule of
/// [`EntityPolicy::processes`](super::EntityPolicy::processes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessAccess(Grant);

impl ProcessAccess {
    /// `source` granted `permissions` on processes of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Processes`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> ProcessAccess {
        ProcessAccess(Grant::new(Bucket::Processes, source, target, permissions))
    }

    /// `source` sends any signal to processes of `target`.
    pub(crate) fn signal(source: impl Into<Source>, target: impl Into<Target>) -> ProcessAccess {
        ProcessAccess(Grant::new(
            Bucket::Processes,
            source,
            target,
            CompositePermission::Signal
                .definition()
                .permissions()
                .iter()
                .copied(),
        ))
    }

    /// `source` has every `process` permission on processes of `target`.
    pub(crate) fn control(source: impl Into<Source>, target: impl Into<Target>) -> ProcessAccess {
        ProcessAccess::allow(source, target, ProcessPermissions::iter())
    }

    /// `source` uses file descriptors that processes of `target` hand it.
    pub(crate) fn use_fds(source: impl Into<Source>, target: impl Into<Target>) -> ProcessAccess {
        ProcessAccess::allow(source, target, [FdPermissions::Use])
    }
}

impl Rule for ProcessAccess {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
