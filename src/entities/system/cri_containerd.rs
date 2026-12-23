// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The CRI containerd, etcd and the Kubernetes control plane files.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, files::FileAccess, filesystem::FilesystemAccess},
    },
};

/// The CRI containerd, etcd and the Kubernetes control plane files.
pub(super) struct CriContainerd;

impl Entity for CriContainerd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Start the kubelet, from the files of its image. Its
                // `process setexec` also lets containerd start containers in
                // the domain they ask for.
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::Kubelet),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::Etcd),
            ],
            files: vec![
                FileAccess::read(D::Etcd, D::EtcdPki),
                FileAccess::manage(D::Etcd, D::EtcdData),
            ],
            filesystem: vec![
                // etcd's PKI, the control plane's configuration and secrets,
                // and /var/lock are written to tmpfs.
                FilesystemAccess::associate(D::EtcdPki, D::Tmpfs),
                FilesystemAccess::associate(D::KubeApiserverConfig, D::Tmpfs),
                FilesystemAccess::associate(D::KubeSchedulerConfig, D::Tmpfs),
                FilesystemAccess::associate(D::KubeApiserverSecret, D::Tmpfs),
                FilesystemAccess::associate(D::KubeControllerManagerSecret, D::Tmpfs),
                FilesystemAccess::associate(D::KubeSchedulerSecret, D::Tmpfs),
                FilesystemAccess::associate(D::VarLock, D::Tmpfs),
                // /etc/cni is a tmpfs mounted with context=cni_conf_t, which
                // labels its superblock cni_conf_t too.
                FilesystemAccess::associate(D::CniConf, D::CniConf),
            ],
            ..Default::default()
        }
    }
}
