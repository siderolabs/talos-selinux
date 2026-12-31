// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The network bucket: an entity's network and netlink sockets.

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Access to network and netlink sockets. A rule of
/// [`EntityPolicy::network`](super::EntityPolicy::network).
///
/// Each socket variant lowers to the [`EntityStatement`] helper of the same
/// name, which has the details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Network {
    /// Permissions of network and netlink classes. Built with
    /// [`Network::allow`].
    Grant(Grant),
    /// Opening TCP connections.
    TcpSocket(Source),
    /// Listening for TCP connections, and serving them.
    TcpListener(Source),
    /// Sending UDP datagrams, and receiving the replies.
    UdpSocket(Source),
    /// Serving UDP.
    UdpListener(Source),
    /// Pinging hosts.
    IcmpSocket(Source),
    /// Sending and receiving raw IP packets.
    RawSocket(Source),
    /// Connecting to and serving SCTP.
    SctpSocket(Source),
}

impl Network {
    /// `source` granted `permissions` on objects of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Network`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> Network {
        Network::Grant(Grant::new(Bucket::Network, source, target, permissions))
    }

    /// `source` opens TCP connections, to any port of any host.
    pub(crate) fn open_tcp_socket(source: impl Into<Source>) -> Network {
        Network::TcpSocket(source.into())
    }

    /// `source` listens for TCP connections, on any port, and serves them.
    pub(crate) fn open_tcp_listener(source: impl Into<Source>) -> Network {
        Network::TcpListener(source.into())
    }

    /// `source` sends UDP datagrams to any host, and receives the replies.
    pub(crate) fn open_udp_socket(source: impl Into<Source>) -> Network {
        Network::UdpSocket(source.into())
    }

    /// `source` serves UDP, on any port. This includes
    /// [`open_udp_socket`](Network::open_udp_socket).
    pub(crate) fn open_udp_listener(source: impl Into<Source>) -> Network {
        Network::UdpListener(source.into())
    }

    /// `source` pings hosts, through ICMP echo sockets.
    pub(crate) fn open_icmp_socket(source: impl Into<Source>) -> Network {
        Network::IcmpSocket(source.into())
    }

    /// `source` sends and receives raw IP packets, or uses iptables.
    pub(crate) fn open_raw_socket(source: impl Into<Source>) -> Network {
        Network::RawSocket(source.into())
    }

    /// `source` connects to and serves SCTP, on any port.
    pub(crate) fn open_sctp_socket(source: impl Into<Source>) -> Network {
        Network::SctpSocket(source.into())
    }

    /// `source` has every permission of `P` on its own sockets of that
    /// class, such as `Network::own_sockets::<NetlinkRouteSocketPermissions>`.
    ///
    /// # Panics
    ///
    /// When `P` is not a [`Bucket::Network`] class.
    pub(crate) fn own_sockets<P: PermissionSet>(source: impl Into<Source>) -> Network {
        Network::allow(source, Target::SelfDomain, P::iter())
    }
}

impl Rule for Network {
    fn statements(&self) -> Vec<EntityStatement> {
        match self {
            Network::Grant(grant) => grant.statements(),
            Network::TcpSocket(source) => EntityStatement::open_tcp_socket(*source),
            Network::TcpListener(source) => EntityStatement::open_tcp_listener(*source),
            Network::UdpSocket(source) => EntityStatement::open_udp_socket(*source),
            Network::UdpListener(source) => EntityStatement::open_udp_listener(*source),
            Network::IcmpSocket(source) => EntityStatement::open_icmp_socket(*source),
            Network::RawSocket(source) => EntityStatement::open_raw_socket(*source),
            Network::SctpSocket(source) => EntityStatement::open_sctp_socket(*source),
        }
    }
}
