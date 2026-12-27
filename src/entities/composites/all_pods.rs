// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by every pod (`pod_p`).
//!
//! The Talos policy's `pod_p` rules are granted to [`CD::Pod`] here. What a
//! privileged pod gets on top is in the pods system entity.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::permissions::{
        capability2::Capability2Permissions, dir::DirPermissions, fifo_file::FifoFilePermissions,
        file::FilePermissions, filesystem::FilesystemPermissions, key::KeyPermissions,
        perf_event::PerfEventPermissions, system::SystemPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, privileges::Privilege,
            processes::ProcessAccess,
        },
    },
};

/// Rules shared by every pod.
pub(super) struct AllPods;

impl Entity for AllPods {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // Run the programs in the pod's own files and in the CRI
            // containerd's images, and the CNI plugins, which `install` tests
            // once it has installed them, without leaving the pod's domain.
            // An exec rule takes a single domain, so these are per member of
            // CD::Pod.
            exec: vec![
                Exec::own(D::Pod, D::PodFile),
                Exec::own(D::Pod, D::ContainerdState),
                Exec::own(D::Pod, D::CniPlugin),
                Exec::own(D::PodPrivileged, D::PodFile),
                Exec::own(D::PodPrivileged, D::ContainerdState),
                Exec::own(D::PodPrivileged, D::CniPlugin),
            ],
            processes: vec![
                // Inherit the CRI containerd's file descriptors.
                ProcessAccess::use_fds(CD::Pod, D::PodCRIContainerd),
            ],
            privileges: vec![
                // Read the kernel log (CAP_SYSLOG).
                Privilege::allow(CD::Pod, [Capability2Permissions::Syslog]),
            ],
            files: vec![
                // Container rootfses the CRI labeled (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(CD::Pod, D::PodFile),
                // Image files of the CRI containerd (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(CD::Pod, D::ContainerdState),
                // emptyDir volumes, the CNI configuration and /etc/hosts
                // under /var/lib/kubelet (`fs_classes (rw)`, subset: dir,
                // file).
                FileAccess::manage(CD::Pod, D::KubeletState),
                // local-path-provisioner volumes on EPHEMERAL
                // (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::Ephemeral),
                // Relabel EPHEMERAL directories to other categories, which
                // TinK does (subset: dir, file). The type stays ephemeral_t,
                // which a Relabel rule can't express.
                FileAccess::allow(
                    CD::Pod,
                    D::Ephemeral,
                    [DirPermissions::RelabelFrom, DirPermissions::RelabelTo],
                ),
                FileAccess::allow(
                    CD::Pod,
                    D::Ephemeral,
                    [FilePermissions::RelabelFrom, FilePermissions::RelabelTo],
                ),
                // The static pods' configuration and secrets
                // (`kube_secret_f`, `fs_classes (ro)`, subset: dir, file,
                // lnk_file).
                FileAccess::read(CD::Pod, D::KubeApiserverConfig),
                FileAccess::read(CD::Pod, D::KubeSchedulerConfig),
                FileAccess::read(CD::Pod, D::KubeApiserverSecret),
                FileAccess::read(CD::Pod, D::KubeControllerManagerSecret),
                FileAccess::read(CD::Pod, D::KubeSchedulerSecret),
                // Logs, /var/lock and seccomp profiles (`log_f`,
                // `fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::VarLog),
                FileAccess::manage(CD::Pod, D::AuditLog),
                FileAccess::manage(CD::Pod, D::ContainersLog),
                FileAccess::manage(CD::Pod, D::PodsLog),
                FileAccess::manage(CD::Pod, D::VarLock),
                FileAccess::manage(CD::Pod, D::SeccompProfile),
                FileAccess::manage(CD::Pod, D::KubeLog),
                // The CNI configuration under /etc/cni, which flannel
                // writes (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::CniConf),
                // Install CNI plugins, as Calico and most CNIs do
                // (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::CniPlugin),
                // Cgroups, for TinK and Docker in a pod (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(CD::Pod, D::Cgroup),
                // Pseudo-terminals (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::Devpts),
                // bpffs (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(CD::Pod, D::Bpf),
                // NFS and CIFS volumes; the filesystem and its mount options
                // still enforce read-only and Unix access (`fs_classes (rw)`,
                // subset: dir, file).
                FileAccess::manage(CD::Pod, D::NetworkFs),
                // Network namespaces (`fs_classes (ro)`, subset: dir, file,
                // lnk_file).
                FileAccess::read(CD::Pod, D::Nsfs),
                // Modules, as flannel calls modprobe, and their parameters
                // (`fs_classes (ro)`, subset: dir, file, lnk_file).
                FileAccess::read(CD::Pod, D::Module),
                FileAccess::read(CD::Pod, D::SysModule),
                // sandboxd's /proc entries, which nsenter from Cilium's
                // apply-sysctl-overwrites looks through (`fs_classes (ro)`,
                // subset: dir, file, lnk_file).
                FileAccess::read(CD::Pod, D::Sandboxd),
                // Mount over /sys/firmware and /proc/bus (subset: dir,
                // file).
                FileAccess::allow(CD::Pod, D::Sysfs, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Pod, D::Sysfs, [FilePermissions::MountOn]),
                FileAccess::allow(CD::Pod, D::Procfs, [DirPermissions::MountOn]),
                FileAccess::allow(CD::Pod, D::Procfs, [FilePermissions::MountOn]),
                // Run anything, mainly from EPHEMERAL, without a transition.
                // Talos grants this on `pod_executable_f`, every file type
                // but k8s_conf_t; these stand in for it until file
                // attributes are modelled.
                FileAccess::allow(
                    CD::Pod,
                    CD::Executable,
                    [FilePermissions::Execute, FilePermissions::ExecuteNoTrans],
                ),
                FileAccess::allow(
                    CD::Pod,
                    D::Ephemeral,
                    [FilePermissions::Execute, FilePermissions::ExecuteNoTrans],
                ),
                FileAccess::allow(
                    CD::Pod,
                    D::KubeletState,
                    [FilePermissions::Execute, FilePermissions::ExecuteNoTrans],
                ),
                // The pipes the CRI containerd hands over: stdio and the
                // runc exec fifo.
                FileAccess::allow(
                    CD::Pod,
                    D::PodCRIContainerd,
                    [
                        FifoFilePermissions::Append,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Ioctl,
                        FifoFilePermissions::Map,
                        FifoFilePermissions::Open,
                        FifoFilePermissions::Read,
                        FifoFilePermissions::Rename,
                        FifoFilePermissions::SetAttr,
                        FifoFilePermissions::Watch,
                        FifoFilePermissions::Write,
                    ],
                ),
            ],
            devices: vec![
                // Pseudo-terminals (`fs_classes (rw)`, subset: chr_file).
                DeviceAccess::read_write_chr(CD::Pod, D::Devpts),
            ],
            filesystem: vec![
                // Filesystems in a pod's mount namespace. CSI drivers mount
                // volumes with an explicit context=, from StorageClass
                // mountOptions, which relabels the filesystem away from fs_t.
                FilesystemAccess::allow(
                    CD::Pod,
                    D::Fs,
                    [
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::QuotaGet,
                        FilesystemPermissions::QuotaMod,
                        FilesystemPermissions::RelabelFrom,
                        FilesystemPermissions::Remount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::Watch,
                    ],
                ),
                // procfs, sysfs, nsfs and devpts, for TinK, /sys/firmware and
                // /proc/bus.
                FilesystemAccess::mount(CD::Pod, D::Procfs),
                FilesystemAccess::mount(CD::Pod, D::Sysfs),
                FilesystemAccess::mount(CD::Pod, D::Nsfs),
                FilesystemAccess::mount(CD::Pod, D::Devpts),
            ],
            ipc: vec![
                // Connect to the sockets privileged pods listen on.
                Ipc::allow(
                    CD::Pod,
                    D::PodPrivileged,
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
            ],
            kernel: vec![
                // Its own keyrings.
                KernelAccess::allow(CD::Pod, Target::SelfDomain, KeyPermissions::iter()),
                // Performance monitoring of its own processes.
                KernelAccess::allow(CD::Pod, Target::SelfDomain, PerfEventPermissions::iter()),
                // Read the kernel log.
                KernelAccess::allow(CD::Pod, D::Kernel, [SystemPermissions::SyslogRead]),
            ],
            ..Default::default()
        }
    }
}
