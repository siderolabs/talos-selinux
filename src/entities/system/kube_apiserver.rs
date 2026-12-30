// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! kube-apiserver.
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

/// kube-apiserver.
pub(super) struct KubeApiserver;

impl Entity for KubeApiserver {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Read its configuration, certificates and keys, which
                // machined writes.
                FileAccess::read(D::KubeApiserver, D::KubeApiserverConfig),
                // Write its audit log under /var/log/audit/kube, and rotate it.
                FileAccess::manage(D::KubeApiserver, D::KubeLog),
            ],
            filesystem: vec![
                // Its configuration and secrets are written to tmpfs.
                FilesystemAccess::associate(D::KubeApiserverConfig, D::Tmpfs),
            ],
            ..Default::default()
        }
    }
}
