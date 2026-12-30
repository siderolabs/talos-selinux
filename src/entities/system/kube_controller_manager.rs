// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! kube-controller-manager.
//!
//! What it shares with the rest of the control plane is in the
//! `KubeControlPlane` composite entity.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess, filesystem::FilesystemAccess},
    },
};

/// kube-controller-manager.
pub(super) struct KubeControllerManager;

impl Entity for KubeControllerManager {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Read its kubeconfig, certificates and keys, which machined
                // writes.
                FileAccess::read(D::KubeControllerManager, D::KubeControllerManagerConfig),
            ],
            filesystem: vec![
                // Its configuration and secrets are written to tmpfs.
                FilesystemAccess::associate(D::KubeControllerManagerConfig, D::Tmpfs),
            ],
            ..Default::default()
        }
    }
}
