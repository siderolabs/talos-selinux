//! The CRI containerd, etcd and the Kubernetes control plane files.

use crate::{
    cil::Target,
    classes::process::ProcessPermissions,
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// The CRI containerd, etcd and the Kubernetes control plane files.
pub(super) struct Cri;

impl Entity for Cri {
    fn statements(&self) -> Vec<EntityStatement> {
        [
            vec![
                // Start containers in the domain asked for.
                EntityStatement::allow(
                    Domain::PodContainerd,
                    Target::SelfDomain,
                    [ProcessPermissions::SetExec],
                ),
            ],
            // Start the kubelet, from the files of its image.
            EntityStatement::exec_labeled_transition(
                Domain::PodContainerd,
                Domain::ContainerdState,
                Domain::Kubelet,
            ),
        ]
        .concat()
    }
}
