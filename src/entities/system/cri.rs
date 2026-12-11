//! The CRI containerd, etcd and the Kubernetes control plane files.

use crate::{
    domains::domain::Domain,
    entities::{
        Entity,
        statement::{EntityStatement, ExecInto},
    },
};

/// The CRI containerd, etcd and the Kubernetes control plane files.
pub(super) struct Cri;

impl Entity for Cri {
    fn statements(&self) -> Vec<EntityStatement> {
        // Start the kubelet, from the files of its image. Its `process
        // setexec` also lets containerd start containers in the domain they
        // ask for.
        EntityStatement::exec(
            Domain::PodCRIContainerd,
            Domain::ContainerdState,
            ExecInto::Requested(Domain::Kubelet),
        )
    }
}
