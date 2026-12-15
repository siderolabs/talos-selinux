// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `key` object class.
///
/// Covers keys and keyrings in the kernel key retention service (`add_key(2)`, `request_key(2)`,
/// `keyctl(2)`): session, user and process keyrings, and the keys stored in them. A key takes the
/// label of the process that created it, or the context written to `/proc/self/attr/keycreate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum KeyPermissions {
    /// View a key's attributes, e.g. type and description (`keyctl describe`, `/proc/keys`).
    View,
    /// Read a key's payload or list a keyring's contents (`keyctl read`).
    Read,
    /// Update or instantiate a key's payload, or add to/clear a keyring (`keyctl update`).
    Write,
    /// Find the key in a keyring search, or search a keyring (`request_key(2)`, `keyctl search`).
    Search,
    /// Link the key into a keyring (`keyctl link`).
    Link,
    /// Change a key's ownership, permissions or timeout (`keyctl chown`, `setperm`, `timeout`).
    SetAttr,
    /// Create a key (`add_key(2)`); the target is the new key's context.
    Create,
}

impl Display for KeyPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyPermissions::View => write!(f, "view"),
            KeyPermissions::Read => write!(f, "read"),
            KeyPermissions::Write => write!(f, "write"),
            KeyPermissions::Search => write!(f, "search"),
            KeyPermissions::Link => write!(f, "link"),
            KeyPermissions::SetAttr => write!(f, "setattr"),
            KeyPermissions::Create => write!(f, "create"),
        }
    }
}

impl PermissionSet for KeyPermissions {
    const CLASS: ObjectClass = ObjectClass::Key;
}
