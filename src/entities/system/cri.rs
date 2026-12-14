// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The CRI containerd, etcd and the Kubernetes control plane files.

use crate::{
    domains::domain::Domain,
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// The CRI containerd, etcd and the Kubernetes control plane files.
pub(super) struct Cri;

impl Entity for Cri {
    fn statements(&self) -> Vec<ES> {
        // Start the kubelet, from the files of its image. Its `process
        // setexec` also lets containerd start containers in the domain they
        // ask for.
        ES::exec(
            Domain::PodCRIContainerd,
            Domain::ContainerdState,
            ExecInto::Requested(Domain::Kubelet),
        )
    }
}
