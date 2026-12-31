// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The pod (CRI) containerd.
//!
//! The containers it runs are [`CD::CriContainer`]: pods, but also etcd, the
//! kubelet and the `ContainerConfig` containers. What it shares with the
//! system containerd is in the `Containerds` composite entity.

use crate::{
    cil::Target,
    classes::{
        ObjectClass, PermissionSet,
        permissions::{
            dir::DirPermissions, fifo_file::FifoFilePermissions, file::FilePermissions,
            filesystem::FilesystemPermissions, key::KeyPermissions, lnk_file::LnkFilePermissions,
            packet_socket::PacketSocketPermissions, process::ProcessPermissions,
            process2::Process2Permissions, sock_file::SockFilePermissions,
            tun_socket::TunSocketPermissions, user_namespace::UserNamespacePermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, create::Create, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, network::Network,
            privileges::Privilege, processes::ProcessAccess,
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
                // Run its shims and runc, which share its executable type.
                Exec::own(D::PodCRIContainerd, D::ContainerdExec),
                // Run programs from its storage without leaving its domain,
                // when it asks for that.
                Exec::own(D::PodCRIContainerd, D::ContainerdState),
                // Run the CNI plugins, and the host binaries they call, such
                // as iptables.
                Exec::own(D::PodCRIContainerd, D::CniPlugin),
                Exec::own(D::PodCRIContainerd, D::BinExec),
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
                // Manage the containers it runs, short of tracing them.
                ProcessAccess::allow(
                    D::PodCRIContainerd,
                    CD::CriContainer,
                    ProcessPermissions::into_set()
                        .difference(&[ProcessPermissions::Ptrace].into())
                        .copied(),
                ),
                // Set up user namespaces for pods: containerd starts a child
                // stopped under ptrace, to hold the namespace open.
                ProcessAccess::allow(
                    D::PodCRIContainerd,
                    Target::SelfDomain,
                    [ProcessPermissions::Ptrace],
                ),
            ],
            privileges: vec![
                // Create those user namespaces.
                Privilege::allow(D::PodCRIContainerd, [UserNamespacePermissions::Create]),
            ],
            files: vec![
                // Its runtime files in /run: the state of its shims, and the
                // links and stdio pipes of the containers.
                FileAccess::manage(D::PodCRIContainerd, D::Run),
                FileAccess::manage(D::PodCRIContainerd, D::PodContainerdRun),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::PodContainerdRun,
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::PodContainerdRun,
                    [
                        FifoFilePermissions::Create,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Ioctl,
                        FifoFilePermissions::Open,
                        FifoFilePermissions::Read,
                        FifoFilePermissions::SetAttr,
                        FifoFilePermissions::Unlink,
                        FifoFilePermissions::Write,
                    ],
                ),
                // Its own API socket and those of its shims.
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::PodContainerdSocket,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // Its storage: images, snapshots and container state.
                FileAccess::manage(D::PodCRIContainerd, D::ContainerdState),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    [FilePermissions::Link],
                ),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Rename,
                        LnkFilePermissions::SetAttr,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                // Relabel its storage. The type can stay containerd_state_t,
                // which a Relabel rule can't express.
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    [DirPermissions::RelabelFrom, DirPermissions::RelabelTo],
                ),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    [FilePermissions::RelabelFrom, FilePermissions::RelabelTo],
                ),
                FileAccess::allow(
                    D::PodCRIContainerd,
                    D::ContainerdState,
                    [
                        LnkFilePermissions::RelabelFrom,
                        LnkFilePermissions::RelabelTo,
                    ],
                ),
                // The /proc entries of the containers it runs, e.g. to join
                // their namespaces and set their OOM score.
                FileAccess::read(D::PodCRIContainerd, CD::CriContainer),
                FileAccess::manage(D::PodCRIContainerd, CD::CriContainer),
                // Find the CNI plugins and the host binaries they call.
                FileAccess::read(D::PodCRIContainerd, D::CniPlugin),
                FileAccess::read(D::PodCRIContainerd, D::BinExec),
                // The CNI configuration in /etc/cni, where it creates net.d:
                // without this the CRI plugin doesn't start. And the state
                // the CNI plugins keep.
                FileAccess::manage(D::PodCRIContainerd, D::CniConf),
                FileAccess::manage(D::PodCRIContainerd, D::CniState),
                // The CDI specs in /var/run/cdi, which describe the devices
                // containers can ask for. It watches them for changes.
                FileAccess::read(D::PodCRIContainerd, D::CdiRun),
                // The pods' logs, which it appends to.
                FileAccess::manage(D::PodCRIContainerd, D::PodsLog),
                FileAccess::allow(D::PodCRIContainerd, D::PodsLog, [FilePermissions::Append]),
                // local-path-provisioner volumes on EPHEMERAL.
                FileAccess::manage(D::PodCRIContainerd, D::Ephemeral),
                // The containers' pseudo-terminals.
                FileAccess::manage(D::PodCRIContainerd, D::Devpts),
            ],
            create: vec![
                // What it creates in /run is pod_containerd_run_t...
                Create::auto(
                    D::PodCRIContainerd,
                    D::Run,
                    [
                        ObjectClass::File,
                        ObjectClass::Dir,
                        ObjectClass::LnkFile,
                        ObjectClass::ChrFile,
                        ObjectClass::BlkFile,
                        ObjectClass::FifoFile,
                    ],
                    D::PodContainerdRun,
                ),
                // ...except for sockets, which are pod_containerd_socket_t.
                //
                // TODO: they should be wherever it creates them, which needs
                // an attribute for every type but pod_containerd_socket_t.
                Create::auto(
                    D::PodCRIContainerd,
                    D::Run,
                    [ObjectClass::SockFile],
                    D::PodContainerdSocket,
                ),
                Create::auto(
                    D::PodCRIContainerd,
                    D::PodContainerdRun,
                    [ObjectClass::SockFile],
                    D::PodContainerdSocket,
                ),
            ],
            devices: vec![
                // The containers' pseudo-terminals.
                DeviceAccess::read_write_chr(D::PodCRIContainerd, D::Devpts),
            ],
            filesystem: vec![
                // Its runtime files and sockets live in /run, a tmpfs.
                FilesystemAccess::associate(D::PodContainerdRun, D::Tmpfs),
                FilesystemAccess::associate(D::PodContainerdSocket, D::Tmpfs),
                // So do the CDI specs.
                FilesystemAccess::associate(D::CdiRun, D::Tmpfs),
                // runc remounts /etc/kubernetes read-only when it mounts the
                // kube configuration into containers.
                FilesystemAccess::allow(
                    D::PodCRIContainerd,
                    D::K8sConf,
                    [FilesystemPermissions::Remount],
                ),
            ],
            ipc: vec![
                // Verify images, through machined's API socket.
                Ipc::connect_stream(D::PodCRIContainerd, D::Init, D::MachineSocket),
                // Connect to the sockets containers serve in /run: cilium-cni,
                // which it runs, talks to the agent's /run/cilium/cilium.sock.
                Ipc::connect_stream(D::PodCRIContainerd, CD::CriContainer, D::PodContainerdRun),
            ],
            network: vec![
                // Pull images, and look up the registries.
                Network::open_tcp_socket(D::PodCRIContainerd),
                Network::open_udp_socket(D::PodCRIContainerd),
                // Serve `kubectl exec`, `attach` and `port-forward`.
                Network::open_tcp_listener(D::PodCRIContainerd),
                // The CNI plugins run in its domain. They set up iptables
                // rules, through a raw socket's options...
                Network::open_raw_socket(D::PodCRIContainerd),
                // ...send ARP announcements and DHCP requests...
                Network::allow(
                    D::PodCRIContainerd,
                    Target::SelfDomain,
                    [
                        PacketSocketPermissions::Bind,
                        PacketSocketPermissions::Create,
                        PacketSocketPermissions::GetAttr,
                        PacketSocketPermissions::GetOpt,
                        PacketSocketPermissions::Ioctl,
                        PacketSocketPermissions::Read,
                        PacketSocketPermissions::SetOpt,
                        PacketSocketPermissions::Write,
                    ],
                ),
                // ...and create TAP devices.
                Network::allow(
                    D::PodCRIContainerd,
                    Target::SelfDomain,
                    [
                        TunSocketPermissions::AttachQueue,
                        TunSocketPermissions::Create,
                    ],
                ),
            ],
            kernel: vec![
                // Manage the containers' keyrings.
                KernelAccess::allow(
                    D::PodCRIContainerd,
                    CD::CriContainer,
                    [
                        KeyPermissions::View,
                        KeyPermissions::Read,
                        KeyPermissions::Write,
                        KeyPermissions::Search,
                        KeyPermissions::Link,
                        KeyPermissions::SetAttr,
                        KeyPermissions::Create,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
