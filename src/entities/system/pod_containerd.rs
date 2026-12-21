// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The pod (CRI) containerd.

use crate::{
    classes::permissions::process2::Process2Permissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, filesystem::FilesystemAccess, processes::ProcessAccess,
        },
    },
};

/// The pod (CRI) containerd, which runs Kubernetes pods.
pub(super) struct PodCRIContainerd;

impl Entity for PodCRIContainerd {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Start containers from the files of their image. A pod lands
                // in pod_t unless containerd asks for another domain: the
                // system containers (etcd, `ContainerConfig` containers) are
                // labeled explicitly, as they share the executable type with
                // pods.
                Exec::auto(D::PodCRIContainerd, D::ContainerdState, D::Pod),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::PodPrivileged),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::Etcd),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::Taloscontainer),
                Exec::requested(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    D::TaloscontainerMachined,
                ),
                // Start containers from a rootfs the CRI labeled pod_file_t.
                // containerd clears the label of a privileged container,
                // which then enters pod_privileged_t; any other asks for
                // pod_t.
                Exec::auto(D::PodCRIContainerd, D::PodFile, D::PodPrivileged),
                Exec::requested(D::PodCRIContainerd, D::PodFile, D::Pod),
            ],
            processes: vec![
                // Containers may run with no_new_privs, and their files may
                // be on a nosuid mount.
                ProcessAccess::allow(
                    D::PodCRIContainerd,
                    CD::CriContainer,
                    [
                        Process2Permissions::NnpTransition,
                        Process2Permissions::NoSuidTransition,
                    ],
                ),
                // Signal the containers it runs.
                ProcessAccess::signal(D::PodCRIContainerd, CD::CriContainer),
            ],
            filesystem: vec![
                // Its runtime files live in /run, a tmpfs.
                FilesystemAccess::associate(D::PodContainerdRun, D::Tmpfs),
            ],
            ..Default::default()
        }
    }
}
