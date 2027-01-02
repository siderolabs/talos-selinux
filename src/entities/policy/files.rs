// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The files bucket: what an entity does with files, directories and links
//! that already exist.

use crate::{
    cil::{Source, Target},
    classes::{
        Permission, PermissionSet,
        permissions::{dir::DirPermissions, file::FilePermissions, lnk_file::LnkFilePermissions},
    },
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Access to filesystem objects that already exist. A rule of
/// [`EntityPolicy::files`](super::EntityPolicy::files).
///
/// Creating objects with a type of their own goes in
/// [`Create`](super::create::Create), and changing their type in
/// [`Relabel`](super::relabel::Relabel), even though both are `file` and
/// `dir` permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileAccess(Grant);

impl FileAccess {
    /// `source` granted `permissions` on objects of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Files`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> FileAccess {
        FileAccess(Grant::new(Bucket::Files, source, target, permissions))
    }

    /// `source` walks and lists directories of `target`, reads and maps its
    /// files, and follows its links.
    pub(crate) fn read(source: impl Into<Source>, target: impl Into<Target>) -> FileAccess {
        let permissions: Vec<Permission> = vec![
            DirPermissions::GetAttr.into(),
            DirPermissions::Open.into(),
            DirPermissions::Read.into(),
            DirPermissions::Search.into(),
            DirPermissions::Watch.into(),
            FilePermissions::GetAttr.into(),
            FilePermissions::Map.into(),
            FilePermissions::Open.into(),
            FilePermissions::Read.into(),
            FilePermissions::Watch.into(),
            LnkFilePermissions::GetAttr.into(),
            LnkFilePermissions::Read.into(),
            LnkFilePermissions::Watch.into(),
        ];
        FileAccess(Grant::new(Bucket::Files, source, target, permissions))
    }

    /// `source` finds shared libraries of `target`, and loads them: reads
    /// them, and maps their code executable.
    ///
    /// This does not let `source` run `target` as a program. For that, use
    /// [`Exec`](super::exec::Exec).
    pub(crate) fn lib_read(source: impl Into<Source>, target: impl Into<Target>) -> FileAccess {
        let permissions: Vec<Permission> = vec![
            DirPermissions::GetAttr.into(),
            DirPermissions::Open.into(),
            DirPermissions::Read.into(),
            DirPermissions::Search.into(),
            FilePermissions::Execute.into(),
            FilePermissions::GetAttr.into(),
            FilePermissions::Map.into(),
            FilePermissions::Open.into(),
            FilePermissions::Read.into(),
            LnkFilePermissions::GetAttr.into(),
            LnkFilePermissions::Read.into(),
        ];
        FileAccess(Grant::new(Bucket::Files, source, target, permissions))
    }

    /// `source` reads and writes directories and files of `target`: adds,
    /// renames and removes their entries, and sets their attributes.
    ///
    /// The objects it adds are `target` too, so this also grants `create`.
    /// To give them another type, use [`Create`](super::create::Create)
    /// alongside.
    pub(crate) fn manage(source: impl Into<Source>, target: impl Into<Target>) -> FileAccess {
        let permissions: Vec<Permission> = vec![
            DirPermissions::AddName.into(),
            DirPermissions::RemoveName.into(),
            DirPermissions::Create.into(),
            DirPermissions::GetAttr.into(),
            DirPermissions::Open.into(),
            DirPermissions::Read.into(),
            DirPermissions::Rmdir.into(),
            DirPermissions::Search.into(),
            DirPermissions::SetAttr.into(),
            DirPermissions::Write.into(),
            FilePermissions::Create.into(),
            FilePermissions::GetAttr.into(),
            FilePermissions::Open.into(),
            FilePermissions::Read.into(),
            FilePermissions::Rename.into(),
            FilePermissions::SetAttr.into(),
            FilePermissions::Unlink.into(),
            FilePermissions::Write.into(),
            FilePermissions::Append.into(),
            FilePermissions::Lock.into(),
            LnkFilePermissions::Create.into(),
            LnkFilePermissions::GetAttr.into(),
            LnkFilePermissions::Open.into(),
            LnkFilePermissions::Read.into(),
            LnkFilePermissions::Rename.into(),
            LnkFilePermissions::SetAttr.into(),
            LnkFilePermissions::Unlink.into(),
            LnkFilePermissions::Write.into(),
            LnkFilePermissions::Append.into(),
            LnkFilePermissions::Lock.into(),
        ];
        FileAccess(Grant::new(Bucket::Files, source, target, permissions))
    }

    /// `source` creates, follows, renames and removes symbolic links of
    /// `target`, and sets their attributes.
    ///
    /// This is only the links themselves. To add and remove their entries in
    /// a directory, use [`manage`](FileAccess::manage) alongside.
    pub(crate) fn manage_links(source: impl Into<Source>, target: impl Into<Target>) -> FileAccess {
        FileAccess::allow(
            source,
            target,
            [
                LnkFilePermissions::Create,
                LnkFilePermissions::GetAttr,
                LnkFilePermissions::Read,
                LnkFilePermissions::Rename,
                LnkFilePermissions::SetAttr,
                LnkFilePermissions::Unlink,
            ],
        )
    }
}

impl Rule for FileAccess {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
