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
    features::{
        capabilities::Capabilities,
        files::{FileContext, FileKind},
    },
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

/// Enumeration of the domains in Talos SELinux policy.
/// A process domain in the Talos SELinux policy.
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
    /// A service machined started without a proper labsel; should not occur.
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
    /// A regular Kubernetes pod.
    Pod,
    /// A privileged Kubernetes pod.
    PodPrivileged,
    /// A container declared via `ContainerConfig`.
    Taloscontainer,
    /// A `ContainerConfig` container that asked for machined access.
    TaloscontainerMachined,

    // Rootfs and state directories.
    System,
    SystemRun,
    SystemRunContainerd,
    RunContainerd,
    Etc,
    SystemVar,
    Ephemeral,
    SystemState,
    Run,
    Opt,
    Usr,

    // Filesystems and pseudo-filesystems.
    Devpts,
    Tmpfs,
    Ramfs,
    Hugetlbfs,
    Rootfs,
    Sysfs,
    SysModule,
    Bpf,
    Debugfs,
    Cgroup,
    Selinuxfs,
    Procfs,
    ProcCmdline,
    ProcSysctl,
    Securityfs,
    Tracefs,
    Efivarfs,
    AnonInodefs,
    BinfmtMisc,
    Bdev,
    Autofs,
    FuseFs,
    ForeignFs,
    IsoFs,
    SysvFs,
    NetworkFs,
    VmblockFs,
    Configfs,
    Futexfs,
    Infinibandeventfs,
    Inotifyfs,
    Nfsd,
    Nsfs,
    Pstore,
    RpcPipefs,
    Usbfs,
    Device,

    // Initial SID objects.
    NullDevice,
    Unlabeled,
    Fs,
    Node,
    NetlabelPeer,
    Netif,
    Port,
    Security,

    // machined.
    InitExec,
    MachineSocket,
    DbusServiceSocket,
    DbusClientSocket,
    Lib,
    BinExec,

    // udevd.
    UdevExec,
    UdevRules,
    UdevHwdb,
    Module,
    UdevSocket,
    RtcDevice,
    MtdDevice,
    WdtDevice,
    TpmDevice,
    ModprobeExec,
    UdevRun,
    MdadmRun,

    // System containerd.
    ContainerdExec,
    SysContainerdSocket,
    SysContainerdRun,

    // System containers.
    ApidSocket,
    ApidRuntimeSocket,
    TrustdRuntimeSocket,

    // CRI containerd, etcd and Kubernetes.
    PodContainerdSocket,
    PodContainerdRun,
    EtcdPki,
    EtcdData,
    CniConf,
    CniPlugin,
    ContainerdPlugin,
    ContainerdState,
    KubeApiserverConfig,
    KubeSchedulerConfig,
    KubeApiserverSecret,
    KubeControllerManagerSecret,
    KubeSchedulerSecret,
    VarLog,
    AuditLog,
    ContainersLog,
    PodsLog,
    VarLock,
    SeccompProfile,
    KubeLog,
    CniState,

    // kubelet.
    K8sConf,
    K8sCredentialproviders,
    KubeletState,

    // Pods.
    PodFile,

    // Devices pod features grant pods access to.
    /// The NVIDIA GPU device nodes: `/dev/nvidia*` and `/dev/nvidia-caps/*`.
    NvidiaDevice,
    /// The AWS Neuron device nodes: `/dev/neuron*`.
    NeuronDevice,

    // Virtual machines.
    SvirtImage,
    VirtContent,
    TapDevice,

    // Services shipped by system extensions.
    /// tailscaled, from the `tailscale` extension.
    Tailscaled,
    /// cloudflared, from the `cloudflared` extension.
    Cloudflared,
}

impl Display for Domain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Domain::Kernel => write!(f, "kernel_t"),
            Domain::Initramfs => write!(f, "initramfs_t"),
            Domain::Init => write!(f, "init_t"),
            Domain::Udev => write!(f, "udev_t"),
            Domain::SystemContainerd => write!(f, "sys_containerd_t"),
            Domain::PodCRIContainerd => write!(f, "pod_containerd_t"),
            Domain::Dashboard => write!(f, "dashboard_t"),
            Domain::Sandboxd => write!(f, "sandboxd_t"),
            Domain::UsermodeHelper => write!(f, "usermode_helper_t"),
            Domain::UnconfinedService => write!(f, "unconfined_service_t"),
            Domain::Apid => write!(f, "apid_t"),
            Domain::Trustd => write!(f, "trustd_t"),
            Domain::Installer => write!(f, "installer_t"),
            Domain::Debug => write!(f, "debug_t"),
            Domain::UnconfinedContainer => write!(f, "unconfined_container_t"),
            Domain::Svirt => write!(f, "svirt_t"),
            Domain::SvirtTcg => write!(f, "svirt_tcg_t"),
            Domain::Etcd => write!(f, "etcd_t"),
            Domain::Kubelet => write!(f, "kubelet_t"),
            Domain::Pod => write!(f, "pod_t"),
            Domain::PodPrivileged => write!(f, "pod_privileged_t"),
            Domain::Taloscontainer => write!(f, "taloscontainer_t"),
            Domain::TaloscontainerMachined => write!(f, "taloscontainer_machined_t"),
            Domain::System => write!(f, "system_t"),
            Domain::SystemRun => write!(f, "system_run_t"),
            Domain::SystemRunContainerd => write!(f, "system_run_containerd_t"),
            Domain::RunContainerd => write!(f, "run_containerd_t"),
            Domain::Etc => write!(f, "etc_t"),
            Domain::SystemVar => write!(f, "system_var_t"),
            Domain::Ephemeral => write!(f, "ephemeral_t"),
            Domain::SystemState => write!(f, "system_state_t"),
            Domain::Run => write!(f, "run_t"),
            Domain::Opt => write!(f, "opt_t"),
            Domain::Usr => write!(f, "usr_t"),
            Domain::Devpts => write!(f, "devpts_t"),
            Domain::Tmpfs => write!(f, "tmpfs_t"),
            Domain::Ramfs => write!(f, "ramfs_t"),
            Domain::Hugetlbfs => write!(f, "hugetlbfs_t"),
            Domain::Rootfs => write!(f, "rootfs_t"),
            Domain::Sysfs => write!(f, "sysfs_t"),
            Domain::SysModule => write!(f, "sys_module_t"),
            Domain::Bpf => write!(f, "bpf_t"),
            Domain::Debugfs => write!(f, "debugfs_t"),
            Domain::Cgroup => write!(f, "cgroup_t"),
            Domain::Selinuxfs => write!(f, "selinuxfs_t"),
            Domain::Procfs => write!(f, "procfs_t"),
            Domain::ProcCmdline => write!(f, "proc_cmdline_t"),
            Domain::ProcSysctl => write!(f, "proc_sysctl_t"),
            Domain::Securityfs => write!(f, "securityfs_t"),
            Domain::Tracefs => write!(f, "tracefs_t"),
            Domain::Efivarfs => write!(f, "efivarfs_t"),
            Domain::AnonInodefs => write!(f, "anon_inodefs_t"),
            Domain::BinfmtMisc => write!(f, "binfmt_misc_t"),
            Domain::Bdev => write!(f, "bdev_t"),
            Domain::Autofs => write!(f, "autofs_t"),
            Domain::FuseFs => write!(f, "fuse_fs_t"),
            Domain::ForeignFs => write!(f, "foreign_fs_t"),
            Domain::IsoFs => write!(f, "iso_fs_t"),
            Domain::SysvFs => write!(f, "sysv_fs_t"),
            Domain::NetworkFs => write!(f, "network_fs_t"),
            Domain::VmblockFs => write!(f, "vmblock_fs_t"),
            Domain::Configfs => write!(f, "configfs_t"),
            Domain::Futexfs => write!(f, "futexfs_t"),
            Domain::Infinibandeventfs => write!(f, "infinibandeventfs_t"),
            Domain::Inotifyfs => write!(f, "inotifyfs_t"),
            Domain::Nfsd => write!(f, "nfsd_t"),
            Domain::Nsfs => write!(f, "nsfs_t"),
            Domain::Pstore => write!(f, "pstore_t"),
            Domain::RpcPipefs => write!(f, "rpc_pipefs_t"),
            Domain::Usbfs => write!(f, "usbfs_t"),
            Domain::Device => write!(f, "device_t"),
            Domain::NullDevice => write!(f, "null_device_t"),
            Domain::Unlabeled => write!(f, "unlabeled_t"),
            Domain::Fs => write!(f, "fs_t"),
            Domain::Node => write!(f, "node_t"),
            Domain::NetlabelPeer => write!(f, "netlabel_peer_t"),
            Domain::Netif => write!(f, "netif_t"),
            Domain::Port => write!(f, "port_t"),
            Domain::Security => write!(f, "security_t"),
            Domain::InitExec => write!(f, "init_exec_t"),
            Domain::MachineSocket => write!(f, "machine_socket_t"),
            Domain::DbusServiceSocket => write!(f, "dbus_service_socket_t"),
            Domain::DbusClientSocket => write!(f, "dbus_client_socket_t"),
            Domain::Lib => write!(f, "lib_t"),
            Domain::BinExec => write!(f, "bin_exec_t"),
            Domain::UdevExec => write!(f, "udev_exec_t"),
            Domain::UdevRules => write!(f, "udev_rules_t"),
            Domain::UdevHwdb => write!(f, "udev_hwdb_t"),
            Domain::Module => write!(f, "module_t"),
            Domain::UdevSocket => write!(f, "udev_socket_t"),
            Domain::RtcDevice => write!(f, "rtc_device_t"),
            Domain::MtdDevice => write!(f, "mtd_device_t"),
            Domain::WdtDevice => write!(f, "wdt_device_t"),
            Domain::TpmDevice => write!(f, "tpm_device_t"),
            Domain::ModprobeExec => write!(f, "modprobe_exec_t"),
            Domain::UdevRun => write!(f, "udev_run_t"),
            Domain::MdadmRun => write!(f, "mdadm_run_t"),
            Domain::ContainerdExec => write!(f, "containerd_exec_t"),
            Domain::SysContainerdSocket => write!(f, "sys_containerd_socket_t"),
            Domain::SysContainerdRun => write!(f, "sys_containerd_run_t"),
            Domain::ApidSocket => write!(f, "apid_socket_t"),
            Domain::ApidRuntimeSocket => write!(f, "apid_runtime_socket_t"),
            Domain::TrustdRuntimeSocket => write!(f, "trustd_runtime_socket_t"),
            Domain::PodContainerdSocket => write!(f, "pod_containerd_socket_t"),
            Domain::PodContainerdRun => write!(f, "pod_containerd_run_t"),
            Domain::EtcdPki => write!(f, "etcd_pki_t"),
            Domain::EtcdData => write!(f, "etcd_data_t"),
            Domain::CniConf => write!(f, "cni_conf_t"),
            Domain::CniPlugin => write!(f, "cni_plugin_t"),
            Domain::ContainerdPlugin => write!(f, "containerd_plugin_t"),
            Domain::ContainerdState => write!(f, "containerd_state_t"),
            Domain::KubeApiserverConfig => write!(f, "kube_apiserver_config_t"),
            Domain::KubeSchedulerConfig => write!(f, "kube_scheduler_config_t"),
            Domain::KubeApiserverSecret => write!(f, "kube_apiserver_secret_t"),
            Domain::KubeControllerManagerSecret => write!(f, "kube_controller_manager_secret_t"),
            Domain::KubeSchedulerSecret => write!(f, "kube_scheduler_secret_t"),
            Domain::VarLog => write!(f, "var_log_t"),
            Domain::AuditLog => write!(f, "audit_log_t"),
            Domain::ContainersLog => write!(f, "containers_log_t"),
            Domain::PodsLog => write!(f, "pods_log_t"),
            Domain::VarLock => write!(f, "var_lock_t"),
            Domain::SeccompProfile => write!(f, "seccomp_profile_t"),
            Domain::KubeLog => write!(f, "kube_log_t"),
            Domain::CniState => write!(f, "cni_state_t"),
            Domain::K8sConf => write!(f, "k8s_conf_t"),
            Domain::K8sCredentialproviders => write!(f, "k8s_credentialproviders_t"),
            Domain::KubeletState => write!(f, "kubelet_state_t"),
            Domain::PodFile => write!(f, "pod_file_t"),
            Domain::NvidiaDevice => write!(f, "nvidia_device_t"),
            Domain::NeuronDevice => write!(f, "neuron_device_t"),
            Domain::SvirtImage => write!(f, "svirt_image_t"),
            Domain::VirtContent => write!(f, "virt_content_t"),
            Domain::TapDevice => write!(f, "tap_device_t"),
            Domain::Tailscaled => write!(f, "tailscaled_t"),
            Domain::Cloudflared => write!(f, "cloudflared_t"),
        }
    }
}

impl PolicyObject for Domain {
    type Definition = DomainDefinition;

    /// The features granted to this domain.
    fn definition(self) -> DomainDefinition {
        match self {
            Domain::Kernel => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Initramfs => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Init => DomainDefinition {
                domain: self,
                is_process: true,
                // machined also reboots, kexecs, loads modules and reads the kernel log.
                capabilities: Capabilities {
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
                },
                files: BTreeSet::new(),
            },
            Domain::Udev => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::SystemContainerd => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::PodCRIContainerd => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Dashboard => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Sandboxd => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::UsermodeHelper => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::UnconfinedService => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Apid => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Trustd => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Installer => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Debug => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::UnconfinedContainer => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Svirt => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::SvirtTcg => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Etcd => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Kubelet => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Pod => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::PodPrivileged => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Taloscontainer => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::TaloscontainerMachined => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },

            // Object types: no capabilities of their own.
            Domain::Etc => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/etc(/.*)?", FileKind::Any),
                    FileContext::new("/usr/share/zoneinfo(/.*)?", FileKind::Any),
                ]),
            },
            Domain::Opt => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/opt(/.*)?", FileKind::Any)]),
            },
            Domain::Usr => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/usr(/.*)?", FileKind::Any)]),
            },
            Domain::System
            | Domain::SystemRun
            | Domain::SystemRunContainerd
            | Domain::RunContainerd
            | Domain::SystemVar
            | Domain::Ephemeral
            | Domain::SystemState
            | Domain::Run => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::Rootfs => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/", FileKind::Any)]),
            },
            Domain::Procfs => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/proc", FileKind::Dir)]),
            },
            Domain::Devpts
            | Domain::Tmpfs
            | Domain::Ramfs
            | Domain::Hugetlbfs
            | Domain::Sysfs
            | Domain::SysModule
            | Domain::Bpf
            | Domain::Debugfs
            | Domain::Cgroup
            | Domain::Selinuxfs
            | Domain::ProcCmdline
            | Domain::ProcSysctl
            | Domain::Securityfs
            | Domain::Tracefs
            | Domain::Efivarfs
            | Domain::AnonInodefs
            | Domain::BinfmtMisc
            | Domain::Bdev
            | Domain::Autofs
            | Domain::FuseFs
            | Domain::ForeignFs
            | Domain::IsoFs
            | Domain::SysvFs
            | Domain::NetworkFs
            | Domain::VmblockFs
            | Domain::Configfs
            | Domain::Futexfs
            | Domain::Infinibandeventfs
            | Domain::Inotifyfs
            | Domain::Nfsd
            | Domain::Nsfs
            | Domain::Pstore
            | Domain::RpcPipefs
            | Domain::Usbfs
            | Domain::Device => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::NullDevice
            | Domain::Unlabeled
            | Domain::Fs
            | Domain::Node
            | Domain::NetlabelPeer
            | Domain::Netif
            | Domain::Port
            | Domain::Security => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::InitExec => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/usr/bin/init", FileKind::File)]),
            },
            Domain::Lib => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/usr/lib(/.*)?", FileKind::Any),
                    FileContext::new("/usr/lib64", FileKind::Any),
                    FileContext::new("/lib", FileKind::Any),
                    FileContext::new("/lib64", FileKind::Any),
                ]),
            },
            Domain::BinExec => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/usr/bin(/.*)?", FileKind::Any),
                    FileContext::new("/usr/sbin", FileKind::Any),
                    FileContext::new("/bin", FileKind::Any),
                    FileContext::new("/sbin", FileKind::Any),
                ]),
            },
            Domain::MachineSocket | Domain::DbusServiceSocket | Domain::DbusClientSocket => {
                DomainDefinition {
                    domain: self,
                    is_process: false,
                    capabilities: Capabilities::default(),
                    files: BTreeSet::new(),
                }
            }
            Domain::UdevExec => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/usr/bin/systemd-udevd", FileKind::File),
                    FileContext::new("/usr/bin/udevadm", FileKind::File),
                    FileContext::new("/usr/lib/udev/[^/.]+", FileKind::File),
                ]),
            },
            Domain::UdevRules => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new(
                    "/usr/lib/udev/rules.d(/.*)?",
                    FileKind::Any,
                )]),
            },
            Domain::UdevHwdb => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new(
                    "/usr/lib/udev/hwdb[.]bin",
                    FileKind::File,
                )]),
            },
            Domain::Module => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/usr/lib/modules(/.*)?", FileKind::Any),
                    FileContext::new("/lib/modules", FileKind::Any),
                ]),
            },
            Domain::ModprobeExec => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/usr/bin/modprobe", FileKind::File)]),
            },
            Domain::UdevSocket
            | Domain::RtcDevice
            | Domain::MtdDevice
            | Domain::WdtDevice
            | Domain::TpmDevice
            | Domain::UdevRun
            | Domain::MdadmRun => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::ContainerdExec => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([
                    FileContext::new("/usr/bin/containerd", FileKind::Any),
                    FileContext::new("/usr/bin/containerd-shim-runc-v2", FileKind::Any),
                    FileContext::new("/usr/bin/runc", FileKind::Any),
                ]),
            },
            Domain::SysContainerdSocket | Domain::SysContainerdRun => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::ApidSocket | Domain::ApidRuntimeSocket | Domain::TrustdRuntimeSocket => {
                DomainDefinition {
                    domain: self,
                    is_process: false,
                    capabilities: Capabilities::default(),
                    files: BTreeSet::new(),
                }
            }
            Domain::CniConf => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/etc/cni(/.*)?", FileKind::Any)]),
            },
            Domain::CniPlugin => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/opt/cni(/.*)?", FileKind::Any)]),
            },
            Domain::ContainerdPlugin => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/opt/containerd(/.*)?", FileKind::Any)]),
            },
            Domain::PodContainerdSocket
            | Domain::PodContainerdRun
            | Domain::EtcdPki
            | Domain::EtcdData
            | Domain::ContainerdState
            | Domain::KubeApiserverConfig
            | Domain::KubeSchedulerConfig
            | Domain::KubeApiserverSecret
            | Domain::KubeControllerManagerSecret
            | Domain::KubeSchedulerSecret
            | Domain::VarLog
            | Domain::AuditLog
            | Domain::ContainersLog
            | Domain::PodsLog
            | Domain::VarLock
            | Domain::SeccompProfile
            | Domain::KubeLog
            | Domain::CniState => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::K8sConf => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/etc/kubernetes(/.*)?", FileKind::Any)]),
            },
            Domain::K8sCredentialproviders => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new(
                    "/usr/local/lib/kubelet/credentialproviders(/.*)?",
                    FileKind::Any,
                )]),
            },
            Domain::KubeletState => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::PodFile => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::NvidiaDevice => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                // nvidia[0-9]+, nvidiactl, nvidia-uvm, nvidia-uvm-tools,
                // nvidia-modeset and nvidia-caps/nvidia-cap[0-9]+.
                files: BTreeSet::from([FileContext::new("/dev/nvidia.*", FileKind::Char)]),
            },
            Domain::NeuronDevice => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/dev/neuron[0-9]+", FileKind::Char)]),
            },
            Domain::SvirtImage | Domain::VirtContent => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::new(),
            },
            Domain::TapDevice => DomainDefinition {
                domain: self,
                is_process: false,
                capabilities: Capabilities::default(),
                files: BTreeSet::from([FileContext::new("/dev/tap[0-9]+", FileKind::Char)]),
            },

            // Services shipped by system extensions.
            Domain::Tailscaled => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
            Domain::Cloudflared => DomainDefinition {
                domain: self,
                is_process: true,
                capabilities: default_capabilities(),
                files: BTreeSet::new(),
            },
        }
    }
}

/// What Talos grants every process today (`common/processes.cil`): every
/// capability but `sys_boot`, `sys_module`, `mac_override`, `mac_admin` and
/// `syslog`, in user namespaces too.
fn default_capabilities() -> Capabilities {
    Capabilities {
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
    pub(super) domain: Domain,
    /// Whether a process should ever run within this domain.
    pub(super) is_process: bool,
    pub(super) capabilities: Capabilities,
    /// The paths labelled with this domain's type.
    pub(super) files: BTreeSet<FileContext>,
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

        // Capabilities, as self rules.
        let capabilities = &self.capabilities;
        rules.extend(CILStatement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability,
        ));
        // if capabilities.userns {
        //     rules.extend(CILStatement::allow_as(
        //         self.domain,
        //         Target::SelfDomain,
        //         ObjectClass::CapUserns,
        //         &capabilities.capability,
        //     ));
        // }
        rules.extend(CILStatement::allow(
            self.domain,
            Target::SelfDomain,
            &capabilities.capability2,
        ));
        // if capabilities.userns {
        //     rules.extend(CILStatement::allow_as(
        //         self.domain,
        //         Target::SelfDomain,
        //         ObjectClass::Cap2Userns,
        //         &capabilities.capability2,
        //     ));
        // }

        rules
    }
}
