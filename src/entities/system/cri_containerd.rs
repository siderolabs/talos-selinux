// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The CRI containerd, and what it needs to start the kubelet.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, filesystem::FilesystemAccess},
    },
};

/// The CRI containerd, and what it needs to start the kubelet.
pub(super) struct CriContainerd;

impl Entity for CriContainerd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Start the kubelet, from the files of its image. Its
                // `process setexec` also lets containerd start containers in
                // the domain they ask for.
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::Kubelet),
            ],
            filesystem: vec![
                // /var/lock is on tmpfs.
                FilesystemAccess::associate(D::VarLock, D::Tmpfs),
                // /etc/cni is a tmpfs mounted with context=cni_conf_t, which
                // labels its superblock cni_conf_t too.
                FilesystemAccess::associate(D::CniConf, D::CniConf),
            ],
            ..Default::default()
        }
    }
}
