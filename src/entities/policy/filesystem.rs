// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The filesystem bucket: what an entity does to whole filesystems, and the
//! filesystems its file types may live on.

use crate::{
    cil::{Source, Target},
    classes::{PermissionSet, permissions::filesystem::FilesystemPermissions},
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// What an entity does to whole filesystems (superblocks), rather than the
/// files on them. A rule of
/// [`EntityPolicy::filesystem`](super::EntityPolicy::filesystem).
///
/// Mounting *on* a directory is `mounton` on the directory, a
/// [`FileAccess`](super::files::FileAccess) rule. The rules here are on the
/// filesystem being mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesystemAccess(Grant);

impl FilesystemAccess {
    /// `source` granted `permissions` on filesystems of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Filesystem`] class, or
    /// are empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> FilesystemAccess {
        FilesystemAccess(Grant::new(Bucket::Filesystem, source, target, permissions))
    }

    /// `source` may mount, remount and unmount filesystems of `target`.
    pub(crate) fn mount(source: impl Into<Source>, target: impl Into<Target>) -> FilesystemAccess {
        FilesystemAccess::allow(
            source,
            target,
            [
                FilesystemPermissions::Mount,
                FilesystemPermissions::Remount,
                FilesystemPermissions::Unmount,
            ],
        )
    }

    /// Files of `file_type` may exist on filesystems of `filesystem`.
    ///
    /// Unlike the other rules, the source here is a file type, not a
    /// process domain.
    pub(crate) fn associate(
        file_type: impl Into<Source>,
        filesystem: impl Into<Target>,
    ) -> FilesystemAccess {
        FilesystemAccess::allow(file_type, filesystem, [FilesystemPermissions::Associate])
    }
}

impl Rule for FilesystemAccess {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
