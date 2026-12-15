// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `kernel_service` object class.
///
/// Covers kernel services that act on a process's behalf under another context, e.g. CacheFiles
/// (`cachefilesd`). The source is the requesting process and the target is the context the
/// service will assume, either as its credentials or as the label of the files it creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum KernelServicePermissions {
    /// Let a kernel service act with the target context as its credentials override.
    UseAsOverride,
    /// Let a kernel service create files with the target context, e.g. `cachefiles`.
    CreateFilesAs,
}

impl Display for KernelServicePermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KernelServicePermissions::UseAsOverride => write!(f, "use_as_override"),
            KernelServicePermissions::CreateFilesAs => write!(f, "create_files_as"),
        }
    }
}

impl PermissionSet for KernelServicePermissions {
    const CLASS: ObjectClass = ObjectClass::KernelService;
}
