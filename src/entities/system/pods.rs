// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Kubernetes pods.

use crate::{
    domains::domain::Domain as D,
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// Kubernetes pods.
pub(super) struct Pods;

impl Entity for Pods {
    fn statements(&self) -> Vec<ES> {
        // Run the programs in the container's own files, without leaving the
        // container's domain.
        [
            D::Pod,
            D::PodPrivileged,
            D::Etcd,
            D::Kubelet,
            D::Taloscontainer,
            D::TaloscontainerMachined,
        ]
        .into_iter()
        .flat_map(|domain| ES::exec(domain, D::PodFile, ExecInto::Own))
        .collect()
    }
}
