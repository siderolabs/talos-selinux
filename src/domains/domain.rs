// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::{
    collections::{BTreeSet, HashSet},
    fmt::Display,
};

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules, Target},
    classes::{
        PermissionSet,
        permissions::{capability::CapabilityPermissions, capability2::Capability2Permissions},
    },
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

use self::{Domain as D, DomainDefinition as Def};

/// Enumeration of the domains in Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Domain {
    // Core system domains.
    /// Kernel threads.
    Kernel,
    /// The initramfs init, before switching root into the real rootfs.
    Initramfs,
    /// machined, which runs as PID 1 (`/usr/bin/init`).
    Init,

    // Services started by machined.
    /// udevd.
    Udev,
    /// The system containerd, which runs Talos's own system containers.
    SystemContainerd,
    /// The CRI containerd, which runs Kubernetes pods.
    PodCRIContainerd,
    /// The Talos dashboard on the console.
    Dashboard,
    /// PID 1 of the sandbox namespace, which launches the CRI, kubelet and pods.
    Sandboxd,
    /// Usermode helpers the kernel spawns (modprobe, poweroff), served by machined.
    UsermodeHelper,
    /// A service machined started without a proper label; should not occur.
    UnconfinedService,

    // Containers run by the system containerd.
    /// apid, the Talos API server.
    Apid,
    /// trustd, which issues certificates to other nodes.
    Trustd,
    /// The Talos installer.
    Installer,
    /// The `talosctl debug` container.
    Debug,
    /// A system container without its own domain, typically an extension service.
    UnconfinedContainer,
    /// A libvirt/qemu virtual machine running with KVM.
    Svirt,
    /// A libvirt/qemu virtual machine running with TCG emulation.
    SvirtTcg,

    // Containers run by the CRI containerd.
    /// etcd.
    Etcd,
    /// The kubelet.
    Kubelet,
    /// kube-apiserver, a static pod.
    KubeApiserver,
    /// kube-controller-manager, a static pod.
    KubeControllerManager,
    /// kube-scheduler, a static pod.
    KubeScheduler,
    /// A regular Kubernetes pod.
    Pod,
    /// A privileged Kubernetes pod.
    PodPrivileged,
    /// A container declared via `ContainerConfig`.
    Taloscontainer,
    /// A `ContainerConfig` container that asked for machined access.
    TaloscontainerMachined,

    // Rootfs and state directories.
    /// /system, Talos's own runtime tree.
    System,
    /// /system/run, runtime files of Talos services.
    SystemRun,
    /// /system/run/containerd, the system containerd's runtime files.
    SystemRunContainerd,
    /// /run/containerd, the CRI containerd's runtime files.
    RunContainerd,
    /// /etc, and the time zone data under /usr/share/zoneinfo.
    Etc,
    /// /system/var, the system containerd's images and snapshots.
    SystemVar,
    /// /var, on the EPHEMERAL partition.
    Ephemeral,
    /// /system/state, the STATE partition holding the machine config.
    SystemState,
    /// /run.
    Run,
    /// /opt.
    Opt,
    /// /usr, where nothing more specific applies.
    Usr,

    // Filesystems and pseudo-filesystems.
    /// Pseudo-terminals, on devpts.
    Devpts,
    /// tmpfs, shm and mqueue filesystems.
    Tmpfs,
    /// ramfs filesystems.
    Ramfs,
    /// hugetlbfs filesystems.
    Hugetlbfs,
    /// The root of the filesystem, and the kernel's initial rootfs.
    Rootfs,
    /// sysfs, where nothing more specific applies.
    Sysfs,
    /// /sys/module, the loaded modules' parameters.
    SysModule,
    /// The BPF filesystem.
    Bpf,
    /// debugfs.
    Debugfs,
    /// cgroup v1 and v2 hierarchies.
    Cgroup,
    /// selinuxfs, the SELinux interface.
    Selinuxfs,
    /// procfs, where nothing more specific applies.
    Procfs,
    /// /proc/cmdline, the kernel command line.
    ProcCmdline,
    /// Sysctls, under /proc/sys.
    ProcSysctl,
    /// securityfs.
    Securityfs,
    /// tracefs.
    Tracefs,
    /// UEFI variables, on efivarfs.
    Efivarfs,
    /// Anonymous inodes, behind eventfd, timerfd and the like.
    AnonInodefs,
    /// binfmt_misc.
    BinfmtMisc,
    /// Block device inodes, on the kernel-internal bdev filesystem.
    Bdev,
    /// autofs mounts.
    Autofs,
    /// FUSE filesystems.
    FuseFs,
    /// Filesystems that cannot store labels, such as FAT, NTFS and HFS.
    ForeignFs,
    /// CD-ROM and DVD images (iso9660, UDF).
    IsoFs,
    /// System V and Version 7 Unix filesystems.
    SysvFs,
    /// Network filesystems, such as NFS and SMB.
    NetworkFs,
    /// Filesystems shared with a hypervisor.
    VmblockFs,
    /// configfs.
    Configfs,
    /// futexfs, on older kernels.
    Futexfs,
    /// InfiniBand event files, on older kernels.
    Infinibandeventfs,
    /// inotifyfs, on older kernels.
    Inotifyfs,
    /// The NFS server's control filesystem.
    Nfsd,
    /// Namespace handles, on nsfs.
    Nsfs,
    /// pstore, kernel logs kept across crashes.
    Pstore,
    /// rpc_pipefs, Sun RPC upcalls.
    RpcPipefs,
    /// usbfs, functionfs and gadgetfs.
    Usbfs,
    /// Device nodes on devtmpfs without a type of their own.
    Devfs,

    // Initial SID objects.
    /// The null device that replaces descriptors a process may not inherit.
    NullDevice,
    /// Objects without a valid label.
    Unlabeled,
    /// Filesystems that store labels in extended attributes, and the
    /// kernel-internal socket and pipe filesystems.
    Fs,
    /// Network nodes (addresses).
    Node,
    /// Peers labelled through NetLabel.
    NetlabelPeer,
    /// Network interfaces.
    Netif,
    /// Network ports.
    Port,
    /// The SELinux security server, for policy queries and changes.
    Security,

    // machined.
    /// machined's executable, /usr/bin/init.
    InitExec,
    /// machined's API socket.
    MachineSocket,
    /// The D-Bus socket of machined's logind emulation, service side.
    DbusServiceSocket,
    /// The D-Bus socket of machined's logind emulation, client side.
    DbusClientSocket,
    /// Shared libraries.
    Lib,
    /// Host binaries, under /usr/bin and /usr/sbin.
    BinExec,

    // udevd.
    /// udevd, udevadm and the udev helpers.
    UdevExec,
    /// The udev rules.
    UdevRules,
    /// The compiled udev hardware database.
    UdevHwdb,
    /// Kernel modules, under /usr/lib/modules.
    Module,
    /// udevd's control socket.
    UdevSocket,
    /// Real-time clock devices.
    RtcDevice,
    /// Raw flash (MTD) devices.
    MtdDevice,
    /// Watchdog devices.
    WdtDevice,
    /// TPM devices.
    TpmDevice,
    /// modprobe, /usr/bin/modprobe.
    ModprobeExec,
    /// udevd's runtime files, under /run/udev.
    UdevRun,
    /// mdadm's runtime files, under /run/mdadm.
    MdadmRun,

    // System containerd.
    /// containerd, its runc shim and runc.
    ContainerdExec,
    /// The system containerd's API socket.
    SysContainerdSocket,
    /// The system containerd's runtime files.
    SysContainerdRun,

    // System containers.
    /// apid's API socket.
    ApidSocket,
    /// The socket machined serves its resource API to apid on.
    ApidRuntimeSocket,
    /// The socket machined serves its resource API to trustd on.
    TrustdRuntimeSocket,

    // CRI containerd, etcd and Kubernetes.
    /// The CRI containerd's API socket.
    PodContainerdSocket,
    /// The CRI containerd's runtime files.
    PodContainerdRun,
    /// Container Device Interface (CDI) specs, under /var/run/cdi.
    CdiRun,
    /// etcd's certificates and keys.
    EtcdPki,
    /// etcd's data directory, /var/lib/etcd.
    EtcdData,
    /// CNI configuration, under /etc/cni.
    CniConf,
    /// CNI plugin binaries, under /opt/cni.
    CniPlugin,
    /// containerd plugins, under /opt/containerd.
    ContainerdPlugin,
    /// The CRI containerd's persistent state, /var/lib/containerd.
    ContainerdState,
    /// kube-apiserver's configuration, e.g. its audit and encryption policies,
    /// and its secrets: certificates and keys.
    KubeApiserverConfig,
    /// kube-controller-manager's configuration and secrets: its kubeconfig,
    /// certificates and keys.
    KubeControllerManagerConfig,
    /// kube-scheduler's configuration and secrets, such as its kubeconfig.
    KubeSchedulerConfig,
    /// /var/log, where nothing more specific applies.
    VarLog,
    /// The kube-apiserver audit log.
    AuditLog,
    /// /var/log/containers, the kubelet's per-container log links.
    ContainersLog,
    /// /var/log/pods, the pods' container logs.
    PodsLog,
    /// /var/lock.
    VarLock,
    /// Seccomp profiles for pods.
    SeccompProfile,
    /// Logs of the Kubernetes control plane components.
    KubeLog,
    /// CNI plugins' state, /var/lib/cni.
    CniState,

    // kubelet.
    /// /etc/kubernetes: the kubelet's configuration, PKI and static pods.
    K8sConf,
    /// The kubelet's image credential provider binaries.
    K8sCredentialproviders,
    /// The kubelet's state, /var/lib/kubelet.
    KubeletState,

    // Pods.
    /// Files of pods' containers: their root filesystems and volumes.
    PodFile,

    // Devices policy features grant pods access to.
    /// The NVIDIA GPU device nodes: `/dev/nvidia*` and `/dev/nvidia-caps/*`.
    NvidiaDevice,
    /// The AWS Neuron device nodes: `/dev/neuron*`.
    NeuronDevice,
    /// The KVM device node, `/dev/kvm`.
    KvmDevice,

    // Virtual machines.
    /// Disk images a virtual machine is using.
    SvirtImage,
    /// Virtual machine images not in use, e.g. read-only installation media.
    VirtContent,
    /// TAP network devices, /dev/tap*.
    TapDevice,

    // Services shipped by system extensions.
    /// tailscaled, from the `tailscale` extension.
    Tailscaled,
    /// cloudflared, from the `cloudflared` extension.
    Cloudflared,
    /// nebula, from the `nebula` extension.
    Nebula,
    /// zerotier-one, from the `zerotier` extension.
    Zerotier,
    /// netbird, from the `netbird` extension.
    Netbird,
    /// newt, from the `newt` extension.
    Newt,
    /// bird, from the `bird2` extension.
    Bird,
    /// lldpd, from the `lldpd` extension.
    Lldpd,
    /// qemu-ga, from the `qemu-guest-agent` extension.
    QemuGuestAgent,
    /// talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.
    Vmtoolsd,
    /// talos-metal-agent, from the `metal-agent` extension.
    MetalAgent,
    /// xen-guest-agent, from the `xen-guest-agent` extension.
    XenGuestAgent,
    /// hv_kvp_daemon, from the `hyperv-guest-agent` extension.
    HypervKvp,
    /// hv_vss_daemon, from the `hyperv-guest-agent` extension.
    HypervVss,
    /// upsmon, from the `nut-client` extension.
    Upsmon,
    /// iscsid, from the `iscsi-tools` extension.
    Iscsid,
    /// multipathd, from the `multipath-tools` extension.
    Multipathd,
    /// rpcbind, from the `nfs-utils` extension.
    Rpcbind,
    /// rpc.statd, from the `nfs-utils` extension.
    RpcStatd,
    /// cachefilesd, from the `cachefilesd` extension.
    Cachefilesd,
    /// zfs-service, from the `zfs` extension.
    ZfsService,
    /// nvidia-persistenced, from the `nvidia-container-toolkit` extension.
    NvidiaPersistenced,
    /// nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.
    NvidiaFabricmanager,
    /// soci-snapshotter-grpc, from the `soci-snapshotter` extension.
    SociSnapshotter,
    /// containerd-stargz-grpc, from the `stargz-snapshotter` extension.
    StargzSnapshotter,
    /// virtlogd, from the `libvirtd` extension.
    Virtlogd,
    /// virtlockd, from the `libvirtd` extension.
    Virtlockd,
    /// virtqemud, from the `libvirtd` extension.
    Virtqemud,
    /// virtstoraged, from the `libvirtd` extension.
    Virtstoraged,
    /// nfs-server, from the `nfs-server` extension.
    NfsServer,
}

impl Display for Domain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            D::Kernel => write!(f, "kernel_t"),
            D::Initramfs => write!(f, "initramfs_t"),
            D::Init => write!(f, "init_t"),
            D::Udev => write!(f, "udev_t"),
            D::SystemContainerd => write!(f, "sys_containerd_t"),
            D::PodCRIContainerd => write!(f, "pod_containerd_t"),
            D::Dashboard => write!(f, "dashboard_t"),
            D::Sandboxd => write!(f, "sandboxd_t"),
            D::UsermodeHelper => write!(f, "usermode_helper_t"),
            D::UnconfinedService => write!(f, "unconfined_service_t"),
            D::Apid => write!(f, "apid_t"),
            D::Trustd => write!(f, "trustd_t"),
            D::Installer => write!(f, "installer_t"),
            D::Debug => write!(f, "debug_t"),
            D::UnconfinedContainer => write!(f, "unconfined_container_t"),
            D::Svirt => write!(f, "svirt_t"),
            D::SvirtTcg => write!(f, "svirt_tcg_t"),
            D::Etcd => write!(f, "etcd_t"),
            D::Kubelet => write!(f, "kubelet_t"),
            D::KubeApiserver => write!(f, "kube_apiserver_t"),
            D::KubeControllerManager => write!(f, "kube_controller_manager_t"),
            D::KubeScheduler => write!(f, "kube_scheduler_t"),
            D::Pod => write!(f, "pod_t"),
            D::PodPrivileged => write!(f, "pod_privileged_t"),
            D::Taloscontainer => write!(f, "taloscontainer_t"),
            D::TaloscontainerMachined => write!(f, "taloscontainer_machined_t"),
            D::System => write!(f, "system_t"),
            D::SystemRun => write!(f, "system_run_t"),
            D::SystemRunContainerd => write!(f, "system_run_containerd_t"),
            D::RunContainerd => write!(f, "run_containerd_t"),
            D::Etc => write!(f, "etc_t"),
            D::SystemVar => write!(f, "system_var_t"),
            D::Ephemeral => write!(f, "ephemeral_t"),
            D::SystemState => write!(f, "system_state_t"),
            D::Run => write!(f, "run_t"),
            D::Opt => write!(f, "opt_t"),
            D::Usr => write!(f, "usr_t"),
            D::Devpts => write!(f, "devpts_t"),
            D::Tmpfs => write!(f, "tmpfs_t"),
            D::Ramfs => write!(f, "ramfs_t"),
            D::Hugetlbfs => write!(f, "hugetlbfs_t"),
            D::Rootfs => write!(f, "rootfs_t"),
            D::Sysfs => write!(f, "sysfs_t"),
            D::SysModule => write!(f, "sys_module_t"),
            D::Bpf => write!(f, "bpf_t"),
            D::Debugfs => write!(f, "debugfs_t"),
            D::Cgroup => write!(f, "cgroup_t"),
            D::Selinuxfs => write!(f, "selinuxfs_t"),
            D::Procfs => write!(f, "procfs_t"),
            D::ProcCmdline => write!(f, "proc_cmdline_t"),
            D::ProcSysctl => write!(f, "proc_sysctl_t"),
            D::Securityfs => write!(f, "securityfs_t"),
            D::Tracefs => write!(f, "tracefs_t"),
            D::Efivarfs => write!(f, "efivarfs_t"),
            D::AnonInodefs => write!(f, "anon_inodefs_t"),
            D::BinfmtMisc => write!(f, "binfmt_misc_t"),
            D::Bdev => write!(f, "bdev_t"),
            D::Autofs => write!(f, "autofs_t"),
            D::FuseFs => write!(f, "fuse_fs_t"),
            D::ForeignFs => write!(f, "foreign_fs_t"),
            D::IsoFs => write!(f, "iso_fs_t"),
            D::SysvFs => write!(f, "sysv_fs_t"),
            D::NetworkFs => write!(f, "network_fs_t"),
            D::VmblockFs => write!(f, "vmblock_fs_t"),
            D::Configfs => write!(f, "configfs_t"),
            D::Futexfs => write!(f, "futexfs_t"),
            D::Infinibandeventfs => write!(f, "infinibandeventfs_t"),
            D::Inotifyfs => write!(f, "inotifyfs_t"),
            D::Nfsd => write!(f, "nfsd_t"),
            D::Nsfs => write!(f, "nsfs_t"),
            D::Pstore => write!(f, "pstore_t"),
            D::RpcPipefs => write!(f, "rpc_pipefs_t"),
            D::Usbfs => write!(f, "usbfs_t"),
            D::Devfs => write!(f, "device_t"),
            D::NullDevice => write!(f, "null_device_t"),
            D::Unlabeled => write!(f, "unlabeled_t"),
            D::Fs => write!(f, "fs_t"),
            D::Node => write!(f, "node_t"),
            D::NetlabelPeer => write!(f, "netlabel_peer_t"),
            D::Netif => write!(f, "netif_t"),
            D::Port => write!(f, "port_t"),
            D::Security => write!(f, "security_t"),
            D::InitExec => write!(f, "init_exec_t"),
            D::MachineSocket => write!(f, "machine_socket_t"),
            D::DbusServiceSocket => write!(f, "dbus_service_socket_t"),
            D::DbusClientSocket => write!(f, "dbus_client_socket_t"),
            D::Lib => write!(f, "lib_t"),
            D::BinExec => write!(f, "bin_exec_t"),
            D::UdevExec => write!(f, "udev_exec_t"),
            D::UdevRules => write!(f, "udev_rules_t"),
            D::UdevHwdb => write!(f, "udev_hwdb_t"),
            D::Module => write!(f, "module_t"),
            D::UdevSocket => write!(f, "udev_socket_t"),
            D::RtcDevice => write!(f, "rtc_device_t"),
            D::MtdDevice => write!(f, "mtd_device_t"),
            D::WdtDevice => write!(f, "wdt_device_t"),
            D::TpmDevice => write!(f, "tpm_device_t"),
            D::ModprobeExec => write!(f, "modprobe_exec_t"),
            D::UdevRun => write!(f, "udev_run_t"),
            D::MdadmRun => write!(f, "mdadm_run_t"),
            D::ContainerdExec => write!(f, "containerd_exec_t"),
            D::SysContainerdSocket => write!(f, "sys_containerd_socket_t"),
            D::SysContainerdRun => write!(f, "sys_containerd_run_t"),
            D::ApidSocket => write!(f, "apid_socket_t"),
            D::ApidRuntimeSocket => write!(f, "apid_runtime_socket_t"),
            D::TrustdRuntimeSocket => write!(f, "trustd_runtime_socket_t"),
            D::PodContainerdSocket => write!(f, "pod_containerd_socket_t"),
            D::PodContainerdRun => write!(f, "pod_containerd_run_t"),
            D::CdiRun => write!(f, "cdi_run_t"),
            D::EtcdPki => write!(f, "etcd_pki_t"),
            D::EtcdData => write!(f, "etcd_data_t"),
            D::CniConf => write!(f, "cni_conf_t"),
            D::CniPlugin => write!(f, "cni_plugin_t"),
            D::ContainerdPlugin => write!(f, "containerd_plugin_t"),
            D::ContainerdState => write!(f, "containerd_state_t"),
            D::KubeApiserverConfig => write!(f, "kube_apiserver_config_t"),
            D::KubeControllerManagerConfig => write!(f, "kube_controller_manager_config_t"),
            D::KubeSchedulerConfig => write!(f, "kube_scheduler_config_t"),
            D::VarLog => write!(f, "var_log_t"),
            D::AuditLog => write!(f, "audit_log_t"),
            D::ContainersLog => write!(f, "containers_log_t"),
            D::PodsLog => write!(f, "pods_log_t"),
            D::VarLock => write!(f, "var_lock_t"),
            D::SeccompProfile => write!(f, "seccomp_profile_t"),
            D::KubeLog => write!(f, "kube_log_t"),
            D::CniState => write!(f, "cni_state_t"),
            D::K8sConf => write!(f, "k8s_conf_t"),
            D::K8sCredentialproviders => write!(f, "k8s_credentialproviders_t"),
            D::KubeletState => write!(f, "kubelet_state_t"),
            D::PodFile => write!(f, "pod_file_t"),
            D::NvidiaDevice => write!(f, "nvidia_device_t"),
            D::NeuronDevice => write!(f, "neuron_device_t"),
            D::KvmDevice => write!(f, "kvm_device_t"),
            D::SvirtImage => write!(f, "svirt_image_t"),
            D::VirtContent => write!(f, "virt_content_t"),
            D::TapDevice => write!(f, "tap_device_t"),
            D::Tailscaled => write!(f, "tailscaled_t"),
            D::Cloudflared => write!(f, "cloudflared_t"),
            D::Nebula => write!(f, "nebula_t"),
            D::Zerotier => write!(f, "zerotier_t"),
            D::Netbird => write!(f, "netbird_t"),
            D::Newt => write!(f, "newt_t"),
            D::Bird => write!(f, "bird_t"),
            D::Lldpd => write!(f, "lldpd_t"),
            D::QemuGuestAgent => write!(f, "qemu_guest_agent_t"),
            D::Vmtoolsd => write!(f, "vmtoolsd_t"),
            D::MetalAgent => write!(f, "metal_agent_t"),
            D::XenGuestAgent => write!(f, "xen_guest_agent_t"),
            D::HypervKvp => write!(f, "hyperv_kvp_t"),
            D::HypervVss => write!(f, "hyperv_vss_t"),
            D::Upsmon => write!(f, "upsmon_t"),
            D::Iscsid => write!(f, "iscsid_t"),
            D::Multipathd => write!(f, "multipathd_t"),
            D::Rpcbind => write!(f, "rpcbind_t"),
            D::RpcStatd => write!(f, "rpc_statd_t"),
            D::Cachefilesd => write!(f, "cachefilesd_t"),
            D::ZfsService => write!(f, "zfs_service_t"),
            D::NvidiaPersistenced => write!(f, "nvidia_persistenced_t"),
            D::NvidiaFabricmanager => write!(f, "nvidia_fabricmanager_t"),
            D::SociSnapshotter => write!(f, "soci_snapshotter_t"),
            D::StargzSnapshotter => write!(f, "stargz_snapshotter_t"),
            D::Virtlogd => write!(f, "virtlogd_t"),
            D::Virtlockd => write!(f, "virtlockd_t"),
            D::Virtqemud => write!(f, "virtqemud_t"),
            D::Virtstoraged => write!(f, "virtstoraged_t"),
            D::NfsServer => write!(f, "nfs_server_t"),
        }
    }
}

impl PolicyObject for Domain {
    type Definition = DomainDefinition;

    /// The features granted to this domain.
    fn definition(self) -> Def {
        match self {
            D::Kernel => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Initramfs => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Init => Def {
                domain: self,
                // machined also reboots, kexecs, loads modules and reads the kernel log.
                process: Some(ProcessFeatures {
                    capability: CapabilityPermissions::into_set(),
                    capability2: HashSet::from([
                        Capability2Permissions::Syslog,
                        Capability2Permissions::WakeAlarm,
                        Capability2Permissions::BlockSuspend,
                        Capability2Permissions::AuditRead,
                        Capability2Permissions::Perfmon,
                        Capability2Permissions::Bpf,
                        Capability2Permissions::CheckpointRestore,
                    ]),
                    userns: true,
                }),
                files: BTreeSet::new(),
            },
            D::Udev => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::SystemContainerd => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::PodCRIContainerd => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Dashboard => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Sandboxd => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::UsermodeHelper => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::UnconfinedService => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Apid => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Trustd => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Installer => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Debug => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::UnconfinedContainer => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Svirt => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::SvirtTcg => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Etcd => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Kubelet => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::KubeApiserver => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::KubeControllerManager => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::KubeScheduler => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Pod => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::PodPrivileged => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Taloscontainer => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::TaloscontainerMachined => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },

            // Object types: no process runs in them.
            D::Etc => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/etc(/.*)?", FileKind::Any),
                    FileContext::new("/usr/share/zoneinfo(/.*)?", FileKind::Any),
                ]),
            },
            D::Opt => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/opt(/.*)?", FileKind::Any)]),
            },
            D::Usr => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/usr(/.*)?", FileKind::Any)]),
            },
            D::System
            | D::SystemRun
            | D::SystemRunContainerd
            | D::RunContainerd
            | D::SystemVar
            | D::Ephemeral
            | D::SystemState
            | D::Run => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::Rootfs => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/", FileKind::Any)]),
            },
            D::Procfs => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/proc", FileKind::Dir)]),
            },
            D::Devpts
            | D::Tmpfs
            | D::Ramfs
            | D::Hugetlbfs
            | D::Sysfs
            | D::SysModule
            | D::Bpf
            | D::Debugfs
            | D::Cgroup
            | D::Selinuxfs
            | D::ProcCmdline
            | D::ProcSysctl
            | D::Securityfs
            | D::Tracefs
            | D::Efivarfs
            | D::AnonInodefs
            | D::BinfmtMisc
            | D::Bdev
            | D::Autofs
            | D::FuseFs
            | D::ForeignFs
            | D::IsoFs
            | D::SysvFs
            | D::NetworkFs
            | D::VmblockFs
            | D::Configfs
            | D::Futexfs
            | D::Infinibandeventfs
            | D::Inotifyfs
            | D::Nfsd
            | D::Nsfs
            | D::Pstore
            | D::RpcPipefs
            | D::Usbfs
            | D::Devfs => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::NullDevice
            | D::Unlabeled
            | D::Fs
            | D::Node
            | D::NetlabelPeer
            | D::Netif
            | D::Port
            | D::Security => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::InitExec => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/usr/bin/init", FileKind::File)]),
            },
            D::Lib => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/usr/lib(/.*)?", FileKind::Any),
                    FileContext::new("/usr/lib64", FileKind::Any),
                    FileContext::new("/lib", FileKind::Any),
                    FileContext::new("/lib64", FileKind::Any),
                ]),
            },
            D::BinExec => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/usr/bin(/.*)?", FileKind::Any),
                    FileContext::new("/usr/sbin", FileKind::Any),
                    FileContext::new("/bin", FileKind::Any),
                    FileContext::new("/sbin", FileKind::Any),
                ]),
            },
            D::MachineSocket | D::DbusServiceSocket | D::DbusClientSocket => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::UdevExec => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/usr/bin/systemd-udevd", FileKind::File),
                    FileContext::new("/usr/bin/udevadm", FileKind::File),
                    FileContext::new("/usr/lib/udev/[^/.]+", FileKind::File),
                ]),
            },
            D::UdevRules => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new(
                    "/usr/lib/udev/rules.d(/.*)?",
                    FileKind::Any,
                )]),
            },
            D::UdevHwdb => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new(
                    "/usr/lib/udev/hwdb[.]bin",
                    FileKind::File,
                )]),
            },
            D::Module => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/usr/lib/modules(/.*)?", FileKind::Any),
                    FileContext::new("/lib/modules", FileKind::Any),
                ]),
            },
            D::ModprobeExec => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/usr/bin/modprobe", FileKind::File)]),
            },
            D::UdevSocket
            | D::RtcDevice
            | D::MtdDevice
            | D::WdtDevice
            | D::TpmDevice
            | D::UdevRun
            | D::MdadmRun => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::ContainerdExec => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([
                    FileContext::new("/usr/bin/containerd", FileKind::File),
                    FileContext::new("/usr/bin/containerd-shim-runc-v2", FileKind::File),
                    FileContext::new("/usr/bin/runc", FileKind::File),
                ]),
            },
            D::SysContainerdSocket | D::SysContainerdRun => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::ApidSocket | D::ApidRuntimeSocket | D::TrustdRuntimeSocket => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::CniConf => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/etc/cni(/.*)?", FileKind::Any)]),
            },
            D::CniPlugin => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/opt/cni(/.*)?", FileKind::Any)]),
            },
            D::ContainerdPlugin => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/opt/containerd(/.*)?", FileKind::Any)]),
            },
            D::PodContainerdSocket
            | D::PodContainerdRun
            | D::CdiRun
            | D::EtcdPki
            | D::EtcdData
            | D::ContainerdState
            | D::KubeApiserverConfig
            | D::KubeControllerManagerConfig
            | D::KubeSchedulerConfig
            | D::VarLog
            | D::AuditLog
            | D::ContainersLog
            | D::PodsLog
            | D::VarLock
            | D::SeccompProfile
            | D::KubeLog
            | D::CniState => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::K8sConf => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/etc/kubernetes(/.*)?", FileKind::Any)]),
            },
            D::K8sCredentialproviders => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new(
                    "/usr/local/lib/kubelet/credentialproviders(/.*)?",
                    FileKind::Any,
                )]),
            },
            D::KubeletState => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::PodFile => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::NvidiaDevice => Def {
                domain: self,
                process: None,
                // nvidia[0-9]+, nvidiactl, nvidia-uvm, nvidia-uvm-tools,
                // nvidia-modeset and nvidia-caps/nvidia-cap[0-9]+.
                files: BTreeSet::from([FileContext::new("/dev/nvidia.*", FileKind::Char)]),
            },
            D::NeuronDevice => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/dev/neuron[0-9]+", FileKind::Char)]),
            },
            D::KvmDevice => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/dev/kvm", FileKind::Char)]),
            },
            D::SvirtImage | D::VirtContent => Def {
                domain: self,
                process: None,
                files: BTreeSet::new(),
            },
            D::TapDevice => Def {
                domain: self,
                process: None,
                files: BTreeSet::from([FileContext::new("/dev/tap[0-9]+", FileKind::Char)]),
            },

            // Services shipped by system extensions.
            D::Tailscaled
            | D::Cloudflared
            | D::Nebula
            | D::Zerotier
            | D::Netbird
            | D::Newt
            | D::Bird
            | D::Lldpd
            | D::QemuGuestAgent
            | D::Vmtoolsd
            | D::MetalAgent
            | D::XenGuestAgent
            | D::HypervKvp
            | D::HypervVss
            | D::Upsmon
            | D::Iscsid
            | D::Multipathd
            | D::Rpcbind
            | D::RpcStatd
            | D::Cachefilesd
            | D::ZfsService
            | D::NvidiaPersistenced
            | D::NvidiaFabricmanager
            | D::SociSnapshotter
            | D::StargzSnapshotter
            | D::Virtlogd
            | D::Virtlockd
            | D::Virtqemud
            | D::Virtstoraged
            | D::NfsServer => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
        }
    }
}

/// What every process gets by default: every capability but `sys_boot`,
/// `sys_module`, `mac_override`, `mac_admin` and `syslog`, in user namespaces
/// too.
fn default_process() -> ProcessFeatures {
    ProcessFeatures {
        capability: HashSet::from([
            CapabilityPermissions::Chown,
            CapabilityPermissions::DacOverride,
            CapabilityPermissions::DacReadSearch,
            CapabilityPermissions::Fowner,
            CapabilityPermissions::Fsetid,
            CapabilityPermissions::Kill,
            CapabilityPermissions::SetGid,
            CapabilityPermissions::SetUid,
            CapabilityPermissions::SetPcap,
            CapabilityPermissions::LinuxImmutable,
            CapabilityPermissions::NetBindService,
            CapabilityPermissions::NetBroadcast,
            CapabilityPermissions::NetAdmin,
            CapabilityPermissions::NetRaw,
            CapabilityPermissions::IpcLock,
            CapabilityPermissions::IpcOwner,
            CapabilityPermissions::SysRawIo,
            CapabilityPermissions::SysChroot,
            CapabilityPermissions::SysPtrace,
            CapabilityPermissions::SysPacct,
            CapabilityPermissions::SysAdmin,
            CapabilityPermissions::SysNice,
            CapabilityPermissions::SysResource,
            CapabilityPermissions::SysTime,
            CapabilityPermissions::SysTtyConfig,
            CapabilityPermissions::Mknod,
            CapabilityPermissions::Lease,
            CapabilityPermissions::AuditWrite,
            CapabilityPermissions::AuditControl,
            CapabilityPermissions::SetFcap,
        ]),
        capability2: HashSet::from([
            Capability2Permissions::WakeAlarm,
            Capability2Permissions::BlockSuspend,
            Capability2Permissions::AuditRead,
            Capability2Permissions::Perfmon,
            Capability2Permissions::Bpf,
            Capability2Permissions::CheckpointRestore,
        ]),
        userns: true,
    }
}

/// Everything a domain is granted, as a set of features.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainDefinition {
    pub(super) domain: D,
    /// What processes running in this domain are granted. `None` for
    /// domains no process runs in.
    pub(super) process: Option<ProcessFeatures>,
    /// The paths labelled with this domain's type.
    pub(super) files: BTreeSet<FileContext>,
}

impl DomainDefinition {
    /// Whether processes run in this domain.
    pub(crate) fn is_process(&self) -> bool {
        self.process.is_some()
    }
}

impl CompileCILRules for DomainDefinition {
    /// The statements that declare this definition's domain and grant it its features.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::Type {
            domain: self.domain,
        }];

        // Files, labelled with this domain's type.
        rules.extend(self.files.iter().map(|file| CILStatement::FileCon {
            path: file.path,
            kind: file.kind,
            user: User::System,
            role: Role::Object,
            domain: self.domain,
            range: LevelRange::single(Level::SystemLow),
        }));

        // Capabilities, as self rules, for domains processes run in.
        if let Some(process) = &self.process {
            rules.extend(CILStatement::allow(
                self.domain,
                Target::SelfDomain,
                &process.capability,
            ));
            // if process.userns {
            //     rules.extend(CILStatement::allow_as(
            //         self.domain,
            //         Target::SelfDomain,
            //         ObjectClass::CapUserns,
            //         &process.capability,
            //     ));
            // }
            rules.extend(CILStatement::allow(
                self.domain,
                Target::SelfDomain,
                &process.capability2,
            ));
            // if process.userns {
            //     rules.extend(CILStatement::allow_as(
            //         self.domain,
            //         Target::SelfDomain,
            //         ObjectClass::Cap2Userns,
            //         &process.capability2,
            //     ));
            // }
        }

        rules
    }
}

/// What a domain processes run in is granted, on top of what entities grant
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessFeatures {
    /// Capabilities 0 to 31, granted through `self` rules on `capability`.
    pub(crate) capability: HashSet<CapabilityPermissions>,
    /// Capabilities 32 and up, granted through `self` rules on `capability2`.
    pub(crate) capability2: HashSet<Capability2Permissions>,
    /// Also grant the capabilities in user namespaces other than the initial
    /// one, through the same rules on `cap_userns` and `cap2_userns`.
    pub(crate) userns: bool,
}

/// A path a domain labels, emitted as a `filecon` for the domain's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct FileContext {
    /// The path, as a regular expression matched against the whole path.
    pub(crate) path: &'static str,
    /// The kind of file the label applies to.
    pub(crate) kind: FileKind,
}

impl FileContext {
    /// Files of `kind` whose path matches `path`.
    pub(crate) const fn new(path: &'static str, kind: FileKind) -> Self {
        FileContext { path, kind }
    }
}

/// The kinds of file a `filecon` can apply to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(unused)]
pub(crate) enum FileKind {
    /// Regular files.
    File,
    /// Directories.
    Dir,
    /// Character devices.
    Char,
    /// Block devices.
    Block,
    /// Unix sockets.
    Socket,
    /// Named pipes.
    Pipe,
    /// Symbolic links.
    Symlink,
    /// Every kind of file.
    Any,
}

impl Display for FileKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileKind::File => write!(f, "file"),
            FileKind::Dir => write!(f, "dir"),
            FileKind::Char => write!(f, "char"),
            FileKind::Block => write!(f, "block"),
            FileKind::Socket => write!(f, "socket"),
            FileKind::Pipe => write!(f, "pipe"),
            FileKind::Symlink => write!(f, "symlink"),
            FileKind::Any => write!(f, "any"),
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every domain's definition builds without panicking.
    #[test]
    fn every_domain_builds() {
        for domain in Domain::iter() {
            domain.definition();
        }
    }

    /// Every domain's definition compiles to CIL without panicking.
    #[test]
    fn every_domain_compiles() {
        for domain in Domain::iter() {
            domain.definition().rules();
        }
    }
}
