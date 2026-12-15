// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `peer` object class.
///
/// Covers the peer label of incoming network traffic, i.e. the context of the remote sender as
/// carried by NetLabel (CIPSO/CALIPSO) or labeled IPsec. Checked when a socket receives traffic,
/// with the peer label as the target. Only active when peer labeling is in use or
/// `always_check_network` is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PeerPermissions {
    /// Receive packets from a labeled peer (NetLabel or labeled IPsec); the target is the
    /// peer's label.
    Recv,
}

impl Display for PeerPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerPermissions::Recv => write!(f, "recv"),
        }
    }
}

impl PermissionSet for PeerPermissions {
    const CLASS: ObjectClass = ObjectClass::Peer;
}
