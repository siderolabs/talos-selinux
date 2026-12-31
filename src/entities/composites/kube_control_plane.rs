// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by the Kubernetes control plane's static pods
//! (`kube_control_plane_p`).
//!
//! These are what any container the CRI runs needs. What each component gets
//! on top is in its own system entity.

use crate::{
    classes::permissions::fifo_file::FifoFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, files::FileAccess, network::Network, processes::ProcessAccess,
        },
    },
};

/// Rules shared by the Kubernetes control plane's static pods.
pub(super) struct KubeControlPlane;

impl Entity for KubeControlPlane {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // An exec rule takes a single domain, so these are per member of
            // CD::KubeControlPlane.
            exec: vec![
                // The CRI containerd starts them, from a rootfs it labeled or
                // from the files of their image. It asks for the domain, which
                // the static pod's seLinuxOptions name.
                Exec::requested(D::PodCRIContainerd, D::PodFile, D::KubeApiserver),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::KubeApiserver),
                Exec::requested(D::PodCRIContainerd, D::PodFile, D::KubeControllerManager),
                Exec::requested(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    D::KubeControllerManager,
                ),
                Exec::requested(D::PodCRIContainerd, D::PodFile, D::KubeScheduler),
                Exec::requested(D::PodCRIContainerd, D::ContainerdState, D::KubeScheduler),
                // Run the programs in those files without leaving their
                // domain.
                Exec::own(D::KubeApiserver, D::PodFile),
                Exec::own(D::KubeApiserver, D::ContainerdState),
                Exec::own(D::KubeControllerManager, D::PodFile),
                Exec::own(D::KubeControllerManager, D::ContainerdState),
                Exec::own(D::KubeScheduler, D::PodFile),
                Exec::own(D::KubeScheduler, D::ContainerdState),
            ],
            processes: vec![
                // Inherit the CRI containerd's file descriptors.
                ProcessAccess::use_fds(CD::KubeControlPlane, D::PodCRIContainerd),
            ],
            files: vec![
                // Its container's root filesystem.
                FileAccess::read(CD::KubeControlPlane, D::PodFile),
                FileAccess::read(CD::KubeControlPlane, D::ContainerdState),
                // The pipes the CRI containerd hands over: stdio and the
                // runc exec fifo.
                FileAccess::allow(
                    CD::KubeControlPlane,
                    D::PodCRIContainerd,
                    [
                        FifoFilePermissions::Append,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Ioctl,
                        FifoFilePermissions::Open,
                        FifoFilePermissions::Read,
                        FifoFilePermissions::Write,
                    ],
                ),
            ],
            network: vec![
                // Serve their APIs, health checks and metrics.
                Network::open_tcp_listener(CD::KubeControlPlane),
                // Connect to each other, etcd, webhooks and the kubelets,
                // and look up their names.
                Network::open_tcp_socket(CD::KubeControlPlane),
                Network::open_udp_socket(CD::KubeControlPlane),
            ],
            ..Default::default()
        }
    }
}
