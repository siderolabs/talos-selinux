//! Kubernetes pods.

use crate::{
    domains::domain::Domain,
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
            Domain::Pod,
            Domain::PodPrivileged,
            Domain::Etcd,
            Domain::Kubelet,
            Domain::Taloscontainer,
            Domain::TaloscontainerMachined,
        ]
        .into_iter()
        .flat_map(|domain| ES::exec(domain, Domain::PodFile, ExecInto::Own))
        .collect()
    }
}
