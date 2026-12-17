// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kernel bucket: what an entity asks of the kernel itself.

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// What an entity asks of the kernel itself. A rule of
/// [`EntityPolicy::kernel`](super::EntityPolicy::kernel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KernelAccess(Grant);

impl KernelAccess {
    /// `source` granted `permissions` on objects of `target`: modules and
    /// other `system` operations, mounting filesystems, the security server,
    /// keys, BPF, perf events, io_uring.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Kernel`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> KernelAccess {
        KernelAccess(Grant::new(Bucket::Kernel, source, target, permissions))
    }
}

impl Rule for KernelAccess {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
