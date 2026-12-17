// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The devices bucket: the device nodes an entity uses.

use crate::{
    cil::{Source, Target},
    classes::{PermissionSet, permissions::chr_file::ChrFilePermissions},
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Access to device nodes. A rule of
/// [`EntityPolicy::devices`](super::EntityPolicy::devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceAccess(Grant);

impl DeviceAccess {
    /// `source` granted `permissions` on device nodes of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Devices`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> DeviceAccess {
        DeviceAccess(Grant::new(Bucket::Devices, source, target, permissions))
    }

    /// `source` opens character devices of `target`, reads and writes them,
    /// and issues ioctls on them.
    pub(crate) fn read_write_chr(
        source: impl Into<Source>,
        target: impl Into<Target>,
    ) -> DeviceAccess {
        DeviceAccess::allow(
            source,
            target,
            [
                ChrFilePermissions::GetAttr,
                ChrFilePermissions::Open,
                ChrFilePermissions::Read,
                ChrFilePermissions::Write,
                ChrFilePermissions::Ioctl,
            ],
        )
    }
}

impl Rule for DeviceAccess {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
