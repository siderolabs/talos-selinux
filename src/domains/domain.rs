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
            D::Device => write!(f, "device_t"),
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
            D::EtcdPki => write!(f, "etcd_pki_t"),
            D::EtcdData => write!(f, "etcd_data_t"),
            D::CniConf => write!(f, "cni_conf_t"),
            D::CniPlugin => write!(f, "cni_plugin_t"),
            D::ContainerdPlugin => write!(f, "containerd_plugin_t"),
            D::ContainerdState => write!(f, "containerd_state_t"),
            D::KubeApiserverConfig => write!(f, "kube_apiserver_config_t"),
            D::KubeSchedulerConfig => write!(f, "kube_scheduler_config_t"),
            D::KubeApiserverSecret => write!(f, "kube_apiserver_secret_t"),
            D::KubeControllerManagerSecret => write!(f, "kube_controller_manager_secret_t"),
            D::KubeSchedulerSecret => write!(f, "kube_scheduler_secret_t"),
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
            D::SvirtImage => write!(f, "svirt_image_t"),
            D::VirtContent => write!(f, "virt_content_t"),
            D::TapDevice => write!(f, "tap_device_t"),
            D::Tailscaled => write!(f, "tailscaled_t"),
            D::Cloudflared => write!(f, "cloudflared_t"),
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
            | D::Device => Def {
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
            | D::EtcdPki
            | D::EtcdData
            | D::ContainerdState
            | D::KubeApiserverConfig
            | D::KubeSchedulerConfig
            | D::KubeApiserverSecret
            | D::KubeControllerManagerSecret
            | D::KubeSchedulerSecret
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
            D::Tailscaled => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
            D::Cloudflared => Def {
                domain: self,
                process: Some(default_process()),
                files: BTreeSet::new(),
            },
        }
    }
}

/// What Talos grants every process today (`common/processes.cil`): every
/// capability but `sys_boot`, `sys_module`, `mac_override`, `mac_admin` and
/// `syslog`, in user namespaces too.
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
