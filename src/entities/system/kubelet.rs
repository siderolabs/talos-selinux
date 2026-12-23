// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kubelet.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess, filesystem::FilesystemAccess},
    },
};

/// The kubelet.
pub(super) struct Kubelet;

impl Entity for Kubelet {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Read its configuration, kubeconfigs and static pod
                // manifests under /etc/kubernetes.
                FileAccess::read(D::Kubelet, D::K8sConf),
            ],
            filesystem: vec![
                // /etc/kubernetes is a tmpfs mounted with context=k8s_conf_t,
                // which labels its superblock k8s_conf_t too.
                FilesystemAccess::associate(D::K8sConf, D::K8sConf),
            ],
            ..Default::default()
        }
    }
}
