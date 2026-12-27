// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kubelet.
//!
//! The Talos policy's `pod_p` is [`CD::CriContainer`] here.

use crate::{
    classes::permissions::{
        capability2::Capability2Permissions, fifo_file::FifoFilePermissions,
        filesystem::FilesystemPermissions, process::ProcessPermissions,
        sock_file::SockFilePermissions, system::SystemPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, exec::Exec, files::FileAccess, filesystem::FilesystemAccess, ipc::Ipc,
            kernel::KernelAccess, privileges::Privilege, processes::ProcessAccess,
        },
    },
};

/// The kubelet.
pub(super) struct Kubelet;

impl Entity for Kubelet {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run the programs in its image (mount, iptables and the
                // like) without leaving its domain.
                Exec::own(D::Kubelet, D::ContainerdState),
                // And those in its container's own files.
                Exec::own(D::Kubelet, D::PodFile),
            ],
            processes: vec![
                // SIGKILL pod processes.
                ProcessAccess::signal(D::Kubelet, CD::CriContainer),
                // And the runc init processes left in an orphaned pod cgroup:
                // when StartContainer is canceled (e.g. on a kubelet
                // restart), runc init stays parked on its exec fifo, still
                // pod_containerd_t as it never executed the entrypoint, and
                // the kubelet kills it before removing the pod cgroup.
                ProcessAccess::allow(
                    D::Kubelet,
                    D::PodCRIContainerd,
                    [ProcessPermissions::SigKill],
                ),
                // Talk to machined over pipes and sockets it hands over.
                ProcessAccess::use_fds(D::Kubelet, D::Init),
            ],
            privileges: vec![
                // Read the kernel log (CAP_SYSLOG).
                Privilege::allow(D::Kubelet, [Capability2Permissions::Syslog]),
            ],
            files: vec![
                // Its configuration, kubeconfigs, PKI and static pod
                // manifests under /etc/kubernetes (`fs_classes (rw)`, subset:
                // dir, file).
                FileAccess::manage(D::Kubelet, D::K8sConf),
                // Its state under /var/lib/kubelet (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(D::Kubelet, D::KubeletState),
                // Connect to the plugin registration and CSI sockets pods
                // create under /var/lib/kubelet, e.g. Rook-Ceph's
                // /registration/rook-ceph.cephfs.csi.ceph.com-reg.sock
                // (subset: sock_file).
                FileAccess::allow(
                    D::Kubelet,
                    D::KubeletState,
                    [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                ),
                // Manage pod processes and their cgroups (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(D::Kubelet, D::Cgroup),
                // Read every process's /proc entries (`fs_classes (ro)`,
                // subset: dir, file, lnk_file).
                FileAccess::read(D::Kubelet, CD::AnyProcessDomain),
                // Manage system configuration in sysfs (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(D::Kubelet, D::Sysfs),
                // Read securityfs (`fs_classes (ro)`, subset: dir, file,
                // lnk_file).
                FileAccess::read(D::Kubelet, D::Securityfs),
                // Mount points and the xtables lock under /run
                // (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(D::Kubelet, D::Run),
                // local-path-provisioner volumes on EPHEMERAL
                // (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(D::Kubelet, D::Ephemeral),
                // The container SELinux contexts under
                // /usr/share/containers/selinux (`fs_classes (ro)`, subset:
                // dir, file, lnk_file).
                FileAccess::read(D::Kubelet, D::Usr),
                // Write to the pipes machined hands it.
                FileAccess::allow(D::Kubelet, D::Init, [FifoFilePermissions::Write]),
                // machined and the CRI containerd set up /var/lib/kubelet
                // (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(D::Init, D::KubeletState),
                FileAccess::manage(D::PodCRIContainerd, D::KubeletState),
                // Pods read the CNI configuration and the /etc/hosts the
                // kubelet writes (`fs_classes (ro)`, subset: dir, file,
                // lnk_file).
                FileAccess::read(CD::CriContainer, D::KubeletState),
            ],
            filesystem: vec![
                // /etc/kubernetes is a tmpfs mounted with context=k8s_conf_t,
                // which labels its superblock k8s_conf_t too.
                FilesystemAccess::associate(D::K8sConf, D::K8sConf),
                // Read filesystem attributes, and remount volumes.
                FilesystemAccess::allow(
                    D::Kubelet,
                    D::Fs,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::Remount,
                    ],
                ),
            ],
            ipc: vec![
                // Hear about power events from machined's logind emulation,
                // over D-Bus.
                Ipc::connect_stream(D::Kubelet, D::Init, D::DbusClientSocket),
                // Run pods, through the CRI containerd's socket.
                Ipc::connect_stream(D::Kubelet, D::PodCRIContainerd, D::PodContainerdSocket),
                // The plugin registration and CSI sockets pods listen on.
                Ipc::allow(
                    D::Kubelet,
                    CD::CriContainer,
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
            ],
            kernel: vec![
                // Read the kernel log.
                KernelAccess::allow(D::Kubelet, D::Kernel, [SystemPermissions::SyslogRead]),
            ],
            ..Default::default()
        }
    }
}
