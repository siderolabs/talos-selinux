// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! etcd.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, files::FileAccess, filesystem::FilesystemAccess,
            network::Network,
        },
    },
};

/// etcd.
pub(super) struct Etcd;

impl Entity for Etcd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run the programs in its container's own files, without
                // leaving its domain.
                Exec::own(D::Etcd, D::PodFile),
            ],
            files: vec![
                // Read its certificates and keys, and keep its data under
                // /var/lib/etcd.
                FileAccess::read(D::Etcd, D::EtcdPki),
                FileAccess::manage(D::Etcd, D::EtcdData),
            ],
            filesystem: vec![
                // Its PKI is written to tmpfs.
                FilesystemAccess::associate(D::EtcdPki, D::Tmpfs),
            ],
            network: vec![
                // Serve clients and the other members.
                Network::open_tcp_listener(D::Etcd),
                // Connect to the other members, and look up their names.
                Network::open_tcp_socket(D::Etcd),
                Network::open_udp_socket(D::Etcd),
            ],
            ..Default::default()
        }
    }
}
