// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `packet` object class.
///
/// Covers individual network packets, labeled by SECMARK rules in iptables or nftables. Checked
/// when a socket sends or receives a packet and when the host forwards one, with the packet's
/// SECMARK type as the target. Nothing is checked unless SECMARK rules exist or
/// `always_check_network` is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum PacketPermissions {
    /// Send a packet; the target is the packet's SECMARK type.
    Send,
    /// Receive a packet; the target is the packet's SECMARK type.
    Recv,
    /// Label packets with this type through a SECMARK rule (iptables/nftables).
    RelabelTo,
    /// Accept a packet that is being forwarded through this host; the target is its SECMARK type.
    ForwardIn,
    /// Send out a packet that is being forwarded through this host; the target is its SECMARK type.
    ForwardOut,
}

impl Display for PacketPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacketPermissions::Send => write!(f, "send"),
            PacketPermissions::Recv => write!(f, "recv"),
            PacketPermissions::RelabelTo => write!(f, "relabelto"),
            PacketPermissions::ForwardIn => write!(f, "forward_in"),
            PacketPermissions::ForwardOut => write!(f, "forward_out"),
        }
    }
}

impl PermissionSet for PacketPermissions {
    const CLASS: ObjectClass = ObjectClass::Packet;
}
