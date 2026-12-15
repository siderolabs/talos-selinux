// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `association` object class.
///
/// Covers labeled IPsec: security associations (SAs) and security policy entries in the kernel's
/// XFRM framework that carry an SELinux context. Checked when traffic is sent over or matched
/// against a labeled SA or policy, and when such entries are installed. Nothing is checked unless
/// labeled IPsec is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum AssociationPermissions {
    /// Send packets over a labeled IPsec security association; the target is the SA's type.
    SendTo,
    /// Receive packets over a labeled IPsec security association; the target is the SA's type.
    RecvFrom,
    /// Create an IPsec security association with this label (XFRM state with a security context).
    SetContext,
    /// Match a labeled IPsec security association against an IPsec policy (SPD) rule.
    PolMatch,
}

impl Display for AssociationPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssociationPermissions::SendTo => write!(f, "sendto"),
            AssociationPermissions::RecvFrom => write!(f, "recvfrom"),
            AssociationPermissions::SetContext => write!(f, "setcontext"),
            AssociationPermissions::PolMatch => write!(f, "polmatch"),
        }
    }
}

impl PermissionSet for AssociationPermissions {
    const CLASS: ObjectClass = ObjectClass::Association;
}
