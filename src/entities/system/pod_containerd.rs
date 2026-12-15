// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The pod (CRI) containerd.

use crate::{
    classes::{composites::CompositePermission, permissions::process2::Process2Permissions},
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// The pod (CRI) containerd, which runs Kubernetes pods.
pub(super) struct PodCRIContainerd;

impl Entity for PodCRIContainerd {
    fn statements(&self) -> Vec<ES> {
        [
            // Start containers from the files of their image. A pod lands in
            // pod_t unless containerd asks for another domain: the system
            // containers (etcd, `ContainerConfig` containers) are labeled
            // explicitly, as they share the executable type with pods.
            ES::exec(
                Domain::PodCRIContainerd,
                Domain::ContainerdState,
                ExecInto::Auto(Domain::Pod),
            ),
            [
                Domain::PodPrivileged,
                Domain::Etcd,
                Domain::Taloscontainer,
                Domain::TaloscontainerMachined,
            ]
            .into_iter()
            .flat_map(|domain| {
                ES::exec(
                    Domain::PodCRIContainerd,
                    Domain::ContainerdState,
                    ExecInto::Requested(domain),
                )
            })
            .collect(),
            // Start containers from a rootfs the CRI labeled pod_file_t.
            // containerd clears the label of a privileged container, which
            // then enters pod_privileged_t; any other asks for pod_t.
            ES::exec(
                Domain::PodCRIContainerd,
                Domain::PodFile,
                ExecInto::Auto(Domain::PodPrivileged),
            ),
            ES::exec(
                Domain::PodCRIContainerd,
                Domain::PodFile,
                ExecInto::Requested(Domain::Pod),
            ),
            // Containers may run with no_new_privs, and their files may be on
            // a nosuid mount.
            vec![ES::allow(
                Domain::PodCRIContainerd,
                CompositeDomain::CriContainer,
                [
                    Process2Permissions::NnpTransition,
                    Process2Permissions::NoSuidTransition,
                ],
            )],
            // Signal the containers it runs.
            ES::allow_composite(
                Domain::PodCRIContainerd,
                CompositeDomain::CriContainer,
                CompositePermission::Signal,
            ),
        ]
        .concat()
    }
}
