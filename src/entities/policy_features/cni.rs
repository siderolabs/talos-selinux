// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! What CNI plugins (Flannel, Calico, Cilium, ...) need to set up the node's
//! networking from their host-network pods.
//!
//! Everything here is in force only while the [`PodCni`](Boolean::PodCni)
//! boolean is on.

use crate::{
    booleans::PolicyBoolean,
    cil::Target,
    classes::permissions::{
        capability::CapabilityPermissions,
        netlink_fib_lookup_socket::NetlinkFibLookupSocketPermissions as Fib,
        netlink_netfilter_socket::NetlinkNetfilterSocketPermissions as Netfilter,
        netlink_route_socket::NetlinkRouteSocketPermissions as Route,
    },
    domains::composites::CompositeDomain as CD,
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, network::Network, privileges::Privilege},
    },
};

/// What CNI plugins need, behind the [`PodCni`](Boolean::PodCni) boolean.
pub(super) struct Cni;

impl Entity for Cni {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodCni,
                EntityPolicy {
                    privileges: vec![
                        // The kernel gates every netlink message that changes
                        // network state on CAP_NET_ADMIN (not CAP_SYS_ADMIN).
                        // Every process domain gets it today through
                        // `default_process`; granting it here as well keeps
                        // this feature whole if that is narrowed.
                        Privilege::allow(CD::Pod, [CapabilityPermissions::NetAdmin]),
                    ],
                    network: vec![
                        // Links, addresses, routes, neighbors, rules and
                        // qdiscs (rtnetlink): veth pairs, bridges, VXLAN
                        // devices and the routes to other nodes.
                        Network::allow(
                            CD::Pod,
                            Target::SelfDomain,
                            [
                                Route::Create,
                                Route::Bind,
                                Route::Connect,
                                Route::GetAttr,
                                Route::GetOpt,
                                Route::SetOpt,
                                Route::Read,
                                Route::Write,
                                Route::Ioctl,
                                Route::Shutdown,
                                Route::NlmsgRead,
                                Route::NlmsgWrite,
                            ],
                        ),
                        // nftables rules, conntrack entries and ipset
                        // (nfnetlink): masquerading, network policy and
                        // service load balancing.
                        Network::allow(
                            CD::Pod,
                            Target::SelfDomain,
                            [
                                Netfilter::Create,
                                Netfilter::Bind,
                                Netfilter::Connect,
                                Netfilter::GetAttr,
                                Netfilter::GetOpt,
                                Netfilter::SetOpt,
                                Netfilter::Read,
                                Netfilter::Write,
                                Netfilter::Ioctl,
                                Netfilter::Shutdown,
                            ],
                        ),
                        // Route lookups in the FIB.
                        Network::allow(
                            CD::Pod,
                            Target::SelfDomain,
                            [
                                Fib::Create,
                                Fib::Bind,
                                Fib::Connect,
                                Fib::GetAttr,
                                Fib::GetOpt,
                                Fib::SetOpt,
                                Fib::Read,
                                Fib::Write,
                                Fib::Ioctl,
                                Fib::Shutdown,
                            ],
                        ),
                    ],
                    ..Default::default()
                },
            )],
            ..Default::default()
        }
    }
}
