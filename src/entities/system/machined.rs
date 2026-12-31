// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! machined, PID 1.

use crate::{
    cil::Target,
    classes::{
        PermissionSet,
        permissions::{
            alg_socket::AlgSocketPermissions, dir::DirPermissions, file::FilePermissions,
            filesystem::FilesystemPermissions, memfd_file::MemfdFilePermissions,
            netlink_audit_socket::NetlinkAuditSocketPermissions,
            netlink_fib_lookup_socket::NetlinkFibLookupSocketPermissions,
            netlink_generic_socket::NetlinkGenericSocketPermissions,
            netlink_netfilter_socket::NetlinkNetfilterSocketPermissions,
            netlink_nflog_socket::NetlinkNflogSocketPermissions,
            netlink_route_socket::NetlinkRouteSocketPermissions,
            netlink_socket::NetlinkSocketPermissions,
            netlink_tcpdiag_socket::NetlinkTcpdiagSocketPermissions,
            netlink_xfrm_socket::NetlinkXfrmSocketPermissions,
            packet_socket::PacketSocketPermissions, process::ProcessPermissions,
            process2::Process2Permissions, system::SystemPermissions,
            tun_socket::TunSocketPermissions, unix_stream_socket::UnixStreamSocketPermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, network::Network,
            processes::ProcessAccess, relabel::Relabel,
        },
    },
};

/// machined, PID 1.
pub(super) struct Machined;

impl Entity for Machined {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run udevadm and host binaries in machined's own domain.
                Exec::own(D::Init, D::UdevExec),
                Exec::own(D::Init, D::BinExec),
                // Start the services, each in the domain machined asks for.
                // Several of them share an executable, and machined runs
                // udevadm in its own domain, so no type transition can pick
                // the domain.
                Exec::requested(D::Init, D::UdevExec, D::Udev),
                Exec::requested(D::Init, D::InitExec, D::Dashboard),
                Exec::requested(D::Init, D::InitExec, D::Sandboxd),
                Exec::requested(D::Init, D::ContainerdExec, D::SystemContainerd),
                Exec::requested(D::Init, D::ContainerdExec, D::PodCRIContainerd),
                // Run modprobe to load modules. That modprobe runs in udev_t,
                // which has the module permissions.
                Exec::auto(D::Init, D::ModprobeExec, D::Udev),
            ],
            processes: vec![
                // Full control of udevd and that modprobe.
                ProcessAccess::control(D::Init, D::Udev),
                // Manage the services it starts, short of tracing them.
                ProcessAccess::allow(
                    D::Init,
                    CD::Service,
                    ProcessPermissions::into_set()
                        .difference(&[ProcessPermissions::Ptrace].into())
                        .copied(),
                ),
                // Their executables are on the NOSUID rootfs squashfs.
                ProcessAccess::allow(
                    D::Init,
                    CD::Service,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Signal every process.
                ProcessAccess::signal(D::Init, CD::AnyProcessDomain),
            ],
            files: vec![
                // TODO: `(typetransition init_t run_t dir "mdadm"
                // mdadm_run_t)`, which labels the /run/mdadm that mdmonitor
                // creates, needs named transitions.
                //
                // mdmonitor manages /run/mdadm, and the map, lock and
                // temporary files in it.
                FileAccess::allow(
                    D::Init,
                    D::MdadmRun,
                    [
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Search,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Write,
                        DirPermissions::AddName,
                        DirPermissions::RemoveName,
                    ],
                ),
                FileAccess::allow(
                    D::Init,
                    D::MdadmRun,
                    [
                        FilePermissions::Create,
                        FilePermissions::Read,
                        FilePermissions::Write,
                        FilePermissions::Open,
                        FilePermissions::GetAttr,
                        FilePermissions::Lock,
                        FilePermissions::Rename,
                        FilePermissions::Unlink,
                    ],
                ),
                // Write the kubelet's configuration, PKI and static pod
                // manifests under /etc/kubernetes.
                FileAccess::manage(D::Init, D::K8sConf),
                // Write the control plane's configuration and secrets, under
                // /system/config and /system/secrets.
                FileAccess::manage(D::Init, D::KubeApiserverConfig),
                FileAccess::manage(D::Init, D::KubeControllerManagerConfig),
                FileAccess::manage(D::Init, D::KubeSchedulerConfig),
                // Write the files it manages in /etc, such as hosts and
                // resolv.conf, and mount the /etc overlay over the rootfs's.
                FileAccess::manage(D::Init, D::Etc),
                FileAccess::allow(D::Init, D::Etc, [DirPermissions::MountOn]),
                // Find and read the kernel modules it loads.
                FileAccess::read(D::Init, D::Module),
                // Copy the kernel and initramfs to kexec into memfds, which
                // have its own type.
                FileAccess::allow(
                    D::Init,
                    Target::SelfDomain,
                    [
                        MemfdFilePermissions::Create,
                        MemfdFilePermissions::GetAttr,
                        MemfdFilePermissions::Map,
                        MemfdFilePermissions::Open,
                        MemfdFilePermissions::Read,
                        MemfdFilePermissions::SetAttr,
                        MemfdFilePermissions::Write,
                    ],
                ),
                // Reach the containerds' sockets, in /system/run/containerd
                // and /run/containerd.
                FileAccess::allow(D::Init, D::System, [DirPermissions::Search]),
                FileAccess::allow(D::Init, D::SystemRun, [DirPermissions::Search]),
                FileAccess::allow(D::Init, D::SysContainerdRun, [DirPermissions::Search]),
                FileAccess::allow(D::Init, D::Run, [DirPermissions::Search]),
                FileAccess::allow(D::Init, D::PodContainerdRun, [DirPermissions::Search]),
            ],
            // Label the paths machined sets up. Talos does that with
            // lsetxattr (selinux.SetLabel and friends), which the kernel
            // checks as a relabel. Each pair is the type the object has
            // before, which is the type of its parent directory, the root of
            // a tmpfs, or unlabeled_t for an xattr filesystem that was never
            // labelled, and the type Talos gives it.
            //
            // Where the object already has its parent's label (the /etc
            // files, the udev rules, the lvm lock directory), Talos skips the
            // relabel, so those need no pair.
            relabel: Relabel::pairs(
                D::Init,
                [
                    // The /run and /system tmpfs roots (mount/v3 PseudoLate).
                    (D::Tmpfs, D::Run),
                    (D::Tmpfs, D::System),
                    // The udev hwdb, copied into a fresh tmpfs.
                    (D::Tmpfs, D::UdevHwdb),
                    // The system directories (SetupSystemDirectories).
                    (D::System, D::Etc),
                    (D::System, D::SystemVar),
                    (D::System, D::SystemRun),
                    (D::SystemRun, D::SysContainerdRun),
                    (D::Run, D::PodContainerdRun),
                    // etcd's PKI, and the secrets and configuration of the
                    // static pods, under /system/secrets and /system/config.
                    (D::System, D::EtcdPki),
                    (D::System, D::KubeApiserverConfig),
                    (D::System, D::KubeControllerManagerConfig),
                    (D::System, D::KubeSchedulerConfig),
                    // The sockets machined listens on: its API, the runtime
                    // sockets of apid and trustd, and the D-Bus sockets of
                    // its logind emulation.
                    (D::SystemRun, D::MachineSocket),
                    (D::SystemRun, D::ApidRuntimeSocket),
                    (D::SystemRun, D::TrustdRuntimeSocket),
                    (D::SystemRun, D::DbusServiceSocket),
                    (D::Run, D::DbusClientSocket),
                    // STATE, relabelled recursively on every read-write
                    // mount. Talos 1.9 to 1.11 left the files in it
                    // unlabeled.
                    (D::Unlabeled, D::SystemState),
                    // The roots of EPHEMERAL and of user volumes.
                    (D::Unlabeled, D::Ephemeral),
                    // The promotable volumes: a directory under EPHEMERAL by
                    // default, a filesystem of their own once promoted.
                    (D::Ephemeral, D::EtcdData),
                    (D::Unlabeled, D::EtcdData),
                    (D::Ephemeral, D::ContainerdState),
                    (D::Unlabeled, D::ContainerdState),
                    (D::Ephemeral, D::KubeletState),
                    (D::Unlabeled, D::KubeletState),
                    (D::Ephemeral, D::VarLog),
                    (D::Unlabeled, D::VarLog),
                    // The directories under them.
                    (D::VarLog, D::AuditLog),
                    (D::AuditLog, D::KubeLog),
                    (D::VarLog, D::ContainersLog),
                    (D::VarLog, D::PodsLog),
                    (D::Ephemeral, D::CniState),
                    (D::KubeletState, D::SeccompProfile),
                    // /var/run/lock, through the /var/run symlink to /run.
                    (D::Run, D::VarLock),
                    // /var/run/cdi, likewise.
                    (D::Run, D::CdiRun),
                    // The /opt overlay, whose upper directory is on
                    // EPHEMERAL.
                    (D::Ephemeral, D::Opt),
                ],
            ),
            devices: vec![
                // virtqemud runs in machined's domain, and opens /dev/kvm to
                // probe what KVM supports (KVM_CHECK_EXTENSION and friends)
                // before it starts a guest.
                DeviceAccess::read_write_chr(D::Init, D::KvmDevice),
            ],
            filesystem: vec![
                // Mount the /etc/kubernetes tmpfs with the k8s_conf_t label,
                // and unmount it.
                FilesystemAccess::allow(
                    D::Init,
                    D::K8sConf,
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::RelabelTo,
                    ],
                ),
                // Mount the tmpfs that holds the managed /etc files with the
                // etc_t label, and unmount it.
                FilesystemAccess::allow(
                    D::Init,
                    D::Etc,
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::RelabelTo,
                    ],
                ),
                // Mounting a tmpfs with `context=` relabels the filesystem
                // from tmpfs_t.
                FilesystemAccess::allow(D::Init, D::Tmpfs, [FilesystemPermissions::RelabelFrom]),
                // etc_t files live on that tmpfs, whose own label is etc_t
                // too...
                FilesystemAccess::associate(D::Etc, Target::SelfDomain),
                // ...on the /etc overlay they are written through...
                FilesystemAccess::associate(D::Etc, D::Fs),
                // ...and on the tmpfses of /system/etc and of the pods'
                // resolv.conf, which are mounted without a label.
                FilesystemAccess::associate(D::Etc, D::Tmpfs),
            ],
            ipc: vec![
                // udevadm talks to udevd over its control socket.
                Ipc::allow(D::Init, D::Udev, [UnixStreamSocketPermissions::ConnectTo]),
                // Connect to the sockets apid listens on.
                Ipc::allow(D::Init, D::Apid, [UnixStreamSocketPermissions::ConnectTo]),
                // Run containers, through the API socket of each containerd.
                Ipc::connect_stream(D::Init, D::SystemContainerd, D::SysContainerdSocket),
                Ipc::connect_stream(D::Init, D::PodCRIContainerd, D::PodContainerdSocket),
            ],
            kernel: vec![
                // Load kernel modules.
                KernelAccess::allow(D::Init, D::Module, [SystemPermissions::ModuleLoad]),
                // Load the kernel and initramfs to kexec, from its memfds.
                KernelAccess::allow(
                    D::Init,
                    Target::SelfDomain,
                    [
                        SystemPermissions::KexecImageLoad,
                        SystemPermissions::KexecInitramfsLoad,
                    ],
                ),
            ],
            network: vec![
                // Own audit netlink socket: read audit records, manage the
                // audit rules and state, and relay userspace messages.
                Network::own_sockets::<NetlinkAuditSocketPermissions>(D::Init),
                // Networking runs in machined, over its own netlink sockets.
                //
                // Links, addresses, routes, neighbors, rules and qdiscs
                // (rtnetlink).
                Network::own_sockets::<NetlinkRouteSocketPermissions>(D::Init),
                // nftables rules and conntrack (nfnetlink).
                Network::own_sockets::<NetlinkNetfilterSocketPermissions>(D::Init),
                // Route lookups in the FIB.
                Network::own_sockets::<NetlinkFibLookupSocketPermissions>(D::Init),
                // Generic netlink families: WireGuard (KubeSpan), ethtool,
                // team and bonding helpers, nl80211.
                Network::own_sockets::<NetlinkGenericSocketPermissions>(D::Init),
                // IPsec states and policies.
                Network::own_sockets::<NetlinkXfrmSocketPermissions>(D::Init),
                // Socket diagnostics (sock_diag), to list open sockets.
                Network::own_sockets::<NetlinkTcpdiagSocketPermissions>(D::Init),
                // Packets logged by nftables `log` rules (NFLOG).
                Network::own_sockets::<NetlinkNflogSocketPermissions>(D::Init),
                // Netlink protocols without a class of their own.
                Network::own_sockets::<NetlinkSocketPermissions>(D::Init),
                // Pull images, fetch the machine config, and check on the
                // Kubernetes API and etcd.
                Network::open_tcp_socket(D::Init),
                Network::open_udp_socket(D::Init),
                // Serve static pods to the kubelet, and DNS to the node and
                // its pods, over TCP and UDP. The UDP rules also cover
                // looking up names, NTP and DHCP.
                Network::open_tcp_listener(D::Init),
                Network::open_udp_listener(D::Init),
                // Neighbor discovery and router advertisements, over ICMPv6.
                Network::open_raw_socket(D::Init),
                // DHCP before there is an address, ARP announcements, LLDP,
                // and packet captures, which read from a mapped ring buffer.
                Network::allow(
                    D::Init,
                    Target::SelfDomain,
                    [
                        PacketSocketPermissions::Bind,
                        PacketSocketPermissions::Create,
                        PacketSocketPermissions::GetAttr,
                        PacketSocketPermissions::GetOpt,
                        PacketSocketPermissions::Ioctl,
                        PacketSocketPermissions::Map,
                        PacketSocketPermissions::Read,
                        PacketSocketPermissions::SetOpt,
                        PacketSocketPermissions::Shutdown,
                        PacketSocketPermissions::Write,
                    ],
                ),
                // The libvirt daemons run in its domain, and create the TAP
                // devices of bridged guests.
                Network::allow(
                    D::Init,
                    Target::SelfDomain,
                    [
                        TunSocketPermissions::AttachQueue,
                        TunSocketPermissions::Create,
                    ],
                ),
                // So does cryptsetup, which encrypts key slots with the
                // kernel's ciphers when its own library lacks them.
                Network::allow(
                    D::Init,
                    Target::SelfDomain,
                    [
                        AlgSocketPermissions::Accept,
                        AlgSocketPermissions::Bind,
                        AlgSocketPermissions::Create,
                        AlgSocketPermissions::GetAttr,
                        AlgSocketPermissions::Read,
                        AlgSocketPermissions::SetOpt,
                        AlgSocketPermissions::Write,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
