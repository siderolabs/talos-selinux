// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by the containers that run arbitrary programs
//! (`workload_p`).

use crate::{
    cil::Target,
    classes::permissions::{
        packet_socket::PacketSocketPermissions, tun_socket::TunSocketPermissions,
    },
    domains::composites::CompositeDomain as CD,
    entities::{
        Entity,
        policy::{EntityPolicy, network::Network},
    },
};

/// Rules shared by the containers that run arbitrary programs.
pub(super) struct Workloads;

impl Entity for Workloads {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // TODO: give each extension service only the sockets it uses.
            network: vec![
                // Connect to and serve anything over IP.
                Network::open_tcp_socket(CD::Workload),
                Network::open_tcp_listener(CD::Workload),
                Network::open_udp_listener(CD::Workload),
                Network::open_sctp_socket(CD::Workload),
                // Ping, and speak protocols such as OSPF.
                Network::open_icmp_socket(CD::Workload),
                Network::open_raw_socket(CD::Workload),
                // Send and receive link-layer frames: ARP, LLDP and packet
                // captures, which read them from a mapped ring buffer.
                Network::allow(
                    CD::Workload,
                    Target::SelfDomain,
                    [
                        PacketSocketPermissions::Bind,
                        PacketSocketPermissions::Create,
                        PacketSocketPermissions::GetAttr,
                        PacketSocketPermissions::GetOpt,
                        PacketSocketPermissions::Ioctl,
                        PacketSocketPermissions::Map,
                        PacketSocketPermissions::Read,
                        PacketSocketPermissions::SetOpt,
                        PacketSocketPermissions::Shutdown,
                        PacketSocketPermissions::Write,
                    ],
                ),
                // Create TUN and TAP devices, for VPNs.
                Network::allow(
                    CD::Workload,
                    Target::SelfDomain,
                    [
                        TunSocketPermissions::AttachQueue,
                        TunSocketPermissions::Create,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
