// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kubelet.

use crate::{
    classes::permissions::{
        blk_file::BlkFilePermissions, capability2::Capability2Permissions, dir::DirPermissions,
        fifo_file::FifoFilePermissions, file::FilePermissions, filesystem::FilesystemPermissions,
        process::ProcessPermissions, sock_file::SockFilePermissions, system::SystemPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, network::Network,
            privileges::Privilege, processes::ProcessAccess, relabel::Relabel,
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
                // And the credential providers extensions ship.
                Exec::own(D::Kubelet, D::K8sCredentialproviders),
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
                // It inherits the descriptors of the CRI containerd, which
                // runs it.
                ProcessAccess::use_fds(D::Kubelet, D::PodCRIContainerd),
            ],
            privileges: vec![
                // Read the kernel log (CAP_SYSLOG).
                Privilege::allow(D::Kubelet, [Capability2Permissions::Syslog]),
            ],
            files: vec![
                // Its configuration, kubeconfigs, PKI and static pod
                // manifests under /etc/kubernetes.
                FileAccess::manage(D::Kubelet, D::K8sConf),
                // Its state under /var/lib/kubelet.
                FileAccess::manage(D::Kubelet, D::KubeletState),
                // Connect to the plugin registration and CSI sockets pods
                // create under /var/lib/kubelet, e.g. Rook-Ceph's
                // /registration/rook-ceph.cephfs.csi.ceph.com-reg.sock, and
                // create its own there, for device plugins and pod resources.
                FileAccess::allow(
                    D::Kubelet,
                    D::KubeletState,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // The volumes of pods: pod_file_t once labeled for their pod,
                // and tmpfs_t for those in memory, such as secrets.
                FileAccess::manage(D::Kubelet, D::PodFile),
                FileAccess::manage(D::Kubelet, D::Tmpfs),
                // It updates the secrets, configmaps and projected volumes
                // by swapping a symbolic link.
                FileAccess::manage_links(D::Kubelet, D::KubeletState),
                FileAccess::manage_links(D::Kubelet, D::PodFile),
                FileAccess::manage_links(D::Kubelet, D::Tmpfs),
                // Mount volumes, one within another too, and the files and
                // directories subPath picks.
                FileAccess::allow(D::Kubelet, D::KubeletState, [DirPermissions::MountOn]),
                FileAccess::allow(D::Kubelet, D::KubeletState, [FilePermissions::MountOn]),
                FileAccess::allow(D::Kubelet, D::PodFile, [DirPermissions::MountOn]),
                FileAccess::allow(D::Kubelet, D::Tmpfs, [DirPermissions::MountOn]),
                // Its own image, and the disk usage of the others.
                FileAccess::manage(D::Kubelet, D::ContainerdState),
                // The logs of pods, which it rotates, and the links to them
                // in /var/log/containers.
                FileAccess::allow(D::Kubelet, D::VarLog, [DirPermissions::Search]),
                FileAccess::manage(D::Kubelet, D::PodsLog),
                FileAccess::manage(D::Kubelet, D::ContainersLog),
                FileAccess::manage_links(D::Kubelet, D::ContainersLog),
                // Check that the seccomp profiles pods ask for exist.
                FileAccess::read(D::Kubelet, D::SeccompProfile),
                // Find the credential providers extensions ship.
                FileAccess::read(D::Kubelet, D::K8sCredentialproviders),
                // The host's CNI configuration and modules, mounted into its
                // container.
                FileAccess::read(D::Kubelet, D::CniConf),
                FileAccess::read(D::Kubelet, D::Module),
                // Find devices in /dev, by their links too.
                FileAccess::read(D::Kubelet, D::Devfs),
                // Check and set the sysctls it relies on, such as
                // vm.overcommit_memory and kernel.panic.
                FileAccess::read(D::Kubelet, D::ProcSysctl),
                FileAccess::allow(D::Kubelet, D::ProcSysctl, [FilePermissions::Write]),
                // Manage pod processes and their cgroups.
                FileAccess::manage(D::Kubelet, D::Cgroup),
                // Read every process's /proc entries.
                FileAccess::read(D::Kubelet, CD::AnyProcessDomain),
                // Manage system configuration in sysfs.
                FileAccess::manage(D::Kubelet, D::Sysfs),
                // Read securityfs.
                FileAccess::read(D::Kubelet, D::Securityfs),
                // Mount points and the xtables lock under /run.
                FileAccess::manage(D::Kubelet, D::Run),
                // local-path-provisioner volumes on EPHEMERAL.
                FileAccess::manage(D::Kubelet, D::Ephemeral),
                // The container SELinux contexts under
                // /usr/share/containers/selinux.
                FileAccess::read(D::Kubelet, D::Usr),
                // Write to the pipes machined hands it.
                FileAccess::allow(D::Kubelet, D::Init, [FifoFilePermissions::Write]),
                // The pipes the CRI containerd hands it: stdio and the runc
                // exec fifo.
                FileAccess::allow(
                    D::Kubelet,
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
                // machined and the CRI containerd set up /var/lib/kubelet.
                FileAccess::manage(D::Init, D::KubeletState),
                FileAccess::manage(D::PodCRIContainerd, D::KubeletState),
                // Pods read the CNI configuration and the /etc/hosts the
                // kubelet writes.
                FileAccess::read(CD::CriContainer, D::KubeletState),
            ],
            // Label volumes and plugin directories for the pods that use
            // them. Having both directions between ephemeral_t and pod_file_t
            // also lets it change only the categories, where the type stays
            // the same.
            relabel: Relabel::pairs(
                D::Kubelet,
                [
                    (D::KubeletState, D::PodFile),
                    (D::Ephemeral, D::PodFile),
                    (D::PodFile, D::Ephemeral),
                ],
            ),
            devices: vec![
                // Watch /dev/kmsg for OOM kills.
                DeviceAccess::read_write_chr(D::Kubelet, D::Devfs),
                // Check, format and mount the disks of volumes, and attach
                // block volumes to loop devices.
                DeviceAccess::allow(
                    D::Kubelet,
                    D::Devfs,
                    [
                        BlkFilePermissions::GetAttr,
                        BlkFilePermissions::Ioctl,
                        BlkFilePermissions::Lock,
                        BlkFilePermissions::Open,
                        BlkFilePermissions::Read,
                        BlkFilePermissions::Write,
                    ],
                ),
            ],
            filesystem: vec![
                // /etc/kubernetes is a tmpfs mounted with context=k8s_conf_t,
                // which labels its superblock k8s_conf_t too.
                FilesystemAccess::associate(D::K8sConf, D::K8sConf),
                // Mount volumes, measure and limit their usage, and mount
                // them with a context= of the pod's, which relabels the
                // filesystem away from fs_t.
                FilesystemAccess::mount(D::Kubelet, D::Fs),
                FilesystemAccess::allow(
                    D::Kubelet,
                    D::Fs,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::QuotaGet,
                        FilesystemPermissions::QuotaMod,
                        FilesystemPermissions::RelabelFrom,
                    ],
                ),
                // Volumes with a context=, once mounted.
                FilesystemAccess::mount(D::Kubelet, D::PodFile),
                FilesystemAccess::allow(
                    D::Kubelet,
                    D::PodFile,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::RelabelTo,
                    ],
                ),
                // Volumes in memory.
                FilesystemAccess::mount(D::Kubelet, D::Tmpfs),
                FilesystemAccess::allow(D::Kubelet, D::Tmpfs, [FilesystemPermissions::GetAttr]),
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
            network: vec![
                // Serve its API and health checks.
                Network::open_tcp_listener(D::Kubelet),
                // Connect to the API server, probe pods and mount network
                // volumes, and look up names.
                Network::open_tcp_socket(D::Kubelet),
                Network::open_udp_socket(D::Kubelet),
                // Keep its iptables chains, through a raw socket's options.
                Network::open_raw_socket(D::Kubelet),
            ],
            ..Default::default()
        }
    }
}
