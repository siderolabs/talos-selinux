// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite domains: named sets of domains, emitted as CIL type attributes.
//!
//! Each composite lists every domain it holds; none is built from another, so
//! the set a rule covers can be read off its composite alone. Most of them
//! follow process lineage, each a superset of the ones under it:
//!
//! ```text
//! any_p
//! ├── host_p                  not in a container
//! │   ├── service_p           started by machined
//! │   └── sandbox_p           started by sandboxd
//! └── container_p             started by a containerd
//!     ├── system_container_p  started by the system containerd
//!     │   ├── extension_p     extension services
//!     │   └── svirt_p         virtual machines
//!     └── cri_container_p     started by the CRI containerd
//!         ├── pod_p           Kubernetes pods
//!         ├── kube_control_plane_p    the control plane's static pods
//!         └── cri_system_container_p  everything but pods
//!             ├── talos_cri_p         etcd and the kubelet
//!             └── taloscontainer_p    `ContainerConfig` containers
//! ```
//!
//! The rest group domains by what they do, across the tree.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain as D,
    object::PolicyObject,
};

use self::{CompositeDomain as CD, CompositeDomainDefinition as Def};

/// A named set of domains, emitted as a type attribute in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum CompositeDomain {
    /// Every process domain: the root of the lineage tree.
    AnyProcessDomain,
    /// Processes outside any container: the kernel, the initramfs, machined,
    /// and the services machined and sandboxd start.
    Host,
    /// Services started by machined.
    Service,
    /// Processes sandboxd starts in the sandbox namespace.
    Sandbox,
    /// Containers run by either containerd.
    Container,
    /// Containers run by the system containerd.
    SystemContainer,
    /// Services shipped by system extensions, run by the system containerd.
    Extension,
    /// libvirt/qemu virtual machines.
    Svirt,
    /// Containers run by the CRI containerd.
    CriContainer,
    /// Containers the CRI containerd runs for Talos rather than for
    /// Kubernetes: everything but pods.
    CriSystemContainer,
    /// The Talos services run by the CRI containerd: etcd and the kubelet.
    TalosCri,
    /// Kubernetes pods, which the kubelet asks the CRI containerd for, other
    /// than those of the control plane.
    Pod,
    /// The Kubernetes control plane's static pods: kube-apiserver,
    /// kube-controller-manager and kube-scheduler. They are not in
    /// [`Pod`](CompositeDomain::Pod), as they need much less than any pod may
    /// do.
    KubeControlPlane,
    /// `ContainerConfig` containers, run by the CRI containerd.
    Taloscontainer,

    // Across the tree.
    /// Both containerd instances.
    Containerd,
    /// Domains that mount the system overlayfs.
    OverlayMounter,
    /// Domains exempt from MCS category checks.
    McsExempt,
    /// libvirt's daemons and the virtual machines they run.
    Hypervisor,
    /// Containers that run programs Talos doesn't ship, or that it can't
    /// know the needs of: pods, `ContainerConfig` containers, extension
    /// services and the debug container.
    Workload,

    // Objects.
    /// Device nodes with a type of their own, which udev relabels them to
    /// from the generic device_t.
    DeviceFile,
    /// Where executables come from: every type a process may be executed
    /// from.
    Executable,
    /// Types a filesystem may be labeled with, whether by its kind, a
    /// `context=` mount option or the label of its root.
    Filesystem,
}

impl Display for CompositeDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CD::AnyProcessDomain => write!(f, "any_p"),
            CD::Host => write!(f, "host_p"),
            CD::Service => write!(f, "service_p"),
            CD::Sandbox => write!(f, "sandbox_p"),
            CD::Container => write!(f, "container_p"),
            CD::SystemContainer => write!(f, "system_container_p"),
            CD::Extension => write!(f, "extension_p"),
            CD::Svirt => write!(f, "svirt_p"),
            CD::CriContainer => write!(f, "cri_container_p"),
            CD::CriSystemContainer => write!(f, "cri_system_container_p"),
            CD::TalosCri => write!(f, "talos_cri_p"),
            CD::Pod => write!(f, "pod_p"),
            CD::KubeControlPlane => write!(f, "kube_control_plane_p"),
            CD::Taloscontainer => write!(f, "taloscontainer_p"),
            CD::Containerd => write!(f, "containerd_p"),
            CD::OverlayMounter => write!(f, "overlay_mounter_p"),
            CD::McsExempt => write!(f, "mcs_exempt_p"),
            CD::Hypervisor => write!(f, "hypervisor_p"),
            CD::Workload => write!(f, "workload_p"),
            CD::DeviceFile => write!(f, "device_f"),
            CD::Executable => write!(f, "executable_f"),
            CD::Filesystem => write!(f, "filesystem_f"),
        }
    }
}

/// The domains a composite domain contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompositeDomainDefinition {
    composite: CD,
    domains: HashSet<D>,
}

impl CompositeDomainDefinition {
    /// A composite holding `domains`.
    fn new(composite: CD, domains: impl IntoIterator<Item = D>) -> CompositeDomainDefinition {
        CompositeDomainDefinition {
            composite,
            domains: domains.into_iter().collect(),
        }
    }

    #[allow(unused)]
    pub(crate) fn domains(&self) -> &HashSet<D> {
        &self.domains
    }
}

impl CompileCILRules for CompositeDomainDefinition {
    /// The statements that declare this composite's type attribute and its members.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::TypeAttribute {
            attribute: self.composite,
        }];

        if !self.domains.is_empty() {
            rules.push(CILStatement::TypeAttributeSet {
                attribute: self.composite,
                domains: D::iter()
                    .filter(|domain| self.domains.contains(domain))
                    .collect(),
            });
        }

        rules
    }
}

impl PolicyObject for CompositeDomain {
    type Definition = CompositeDomainDefinition;

    /// The domains this composite contains.
    fn definition(self) -> Def {
        match self {
            CD::AnyProcessDomain => Def::new(
                self,
                D::iter().filter(|domain| domain.definition().is_process()),
            ),
            CD::Host => Def::new(
                self,
                [
                    D::Kernel,
                    D::Initramfs,
                    D::Init,
                    D::Udev,
                    D::Dashboard,
                    D::SystemContainerd,
                    D::Sandboxd,
                    D::UsermodeHelper,
                    D::UnconfinedService,
                    D::PodCRIContainerd,
                ],
            ),
            CD::Service => Def::new(
                self,
                [
                    D::Udev,
                    D::Dashboard,
                    D::SystemContainerd,
                    D::Sandboxd,
                    // TODO: the kernel spawns these, not machined; machined
                    // only serves them.
                    D::UsermodeHelper,
                    D::UnconfinedService,
                ],
            ),
            CD::Sandbox => Def::new(self, [D::PodCRIContainerd]),
            CD::Container => Def::new(
                self,
                [
                    D::Apid,
                    D::Trustd,
                    D::Installer,
                    D::Debug,
                    D::UnconfinedContainer,
                    D::Tailscaled,
                    D::Cloudflared,
                    D::Nebula,
                    D::Zerotier,
                    D::Netbird,
                    D::Newt,
                    D::Bird,
                    D::Lldpd,
                    D::QemuGuestAgent,
                    D::Vmtoolsd,
                    D::MetalAgent,
                    D::XenGuestAgent,
                    D::HypervKvp,
                    D::HypervVss,
                    D::Upsmon,
                    D::Iscsid,
                    D::Multipathd,
                    D::Rpcbind,
                    D::RpcStatd,
                    D::Cachefilesd,
                    D::ZfsService,
                    D::NvidiaPersistenced,
                    D::NvidiaFabricmanager,
                    D::SociSnapshotter,
                    D::StargzSnapshotter,
                    D::Virtlogd,
                    D::Virtlockd,
                    D::Virtqemud,
                    D::Virtstoraged,
                    D::NfsServer,
                    D::Svirt,
                    D::SvirtTcg,
                    D::Etcd,
                    D::Kubelet,
                    D::KubeApiserver,
                    D::KubeControllerManager,
                    D::KubeScheduler,
                    D::Pod,
                    D::PodPrivileged,
                    D::Taloscontainer,
                    D::TaloscontainerMachined,
                ],
            ),
            CD::SystemContainer => Def::new(
                self,
                [
                    D::Apid,
                    D::Trustd,
                    D::Installer,
                    D::Debug,
                    D::UnconfinedContainer,
                    D::Tailscaled,
                    D::Cloudflared,
                    D::Nebula,
                    D::Zerotier,
                    D::Netbird,
                    D::Newt,
                    D::Bird,
                    D::Lldpd,
                    D::QemuGuestAgent,
                    D::Vmtoolsd,
                    D::MetalAgent,
                    D::XenGuestAgent,
                    D::HypervKvp,
                    D::HypervVss,
                    D::Upsmon,
                    D::Iscsid,
                    D::Multipathd,
                    D::Rpcbind,
                    D::RpcStatd,
                    D::Cachefilesd,
                    D::ZfsService,
                    D::NvidiaPersistenced,
                    D::NvidiaFabricmanager,
                    D::SociSnapshotter,
                    D::StargzSnapshotter,
                    D::Virtlogd,
                    D::Virtlockd,
                    D::Virtqemud,
                    D::Virtstoraged,
                    D::NfsServer,
                    D::Svirt,
                    D::SvirtTcg,
                ],
            ),
            CD::Extension => Def::new(
                self,
                [
                    D::Tailscaled,
                    D::Cloudflared,
                    D::Nebula,
                    D::Zerotier,
                    D::Netbird,
                    D::Newt,
                    D::Bird,
                    D::Lldpd,
                    D::QemuGuestAgent,
                    D::Vmtoolsd,
                    D::MetalAgent,
                    D::XenGuestAgent,
                    D::HypervKvp,
                    D::HypervVss,
                    D::Upsmon,
                    D::Iscsid,
                    D::Multipathd,
                    D::Rpcbind,
                    D::RpcStatd,
                    D::Cachefilesd,
                    D::ZfsService,
                    D::NvidiaPersistenced,
                    D::NvidiaFabricmanager,
                    D::SociSnapshotter,
                    D::StargzSnapshotter,
                    D::Virtlogd,
                    D::Virtlockd,
                    D::Virtqemud,
                    D::Virtstoraged,
                    D::NfsServer,
                ],
            ),
            CD::Svirt => Def::new(self, [D::Svirt, D::SvirtTcg]),
            CD::CriContainer => Def::new(
                self,
                [
                    D::Etcd,
                    D::Kubelet,
                    D::KubeApiserver,
                    D::KubeControllerManager,
                    D::KubeScheduler,
                    D::Pod,
                    D::PodPrivileged,
                    D::Taloscontainer,
                    D::TaloscontainerMachined,
                ],
            ),
            CD::CriSystemContainer => Def::new(
                self,
                [
                    D::Etcd,
                    D::Kubelet,
                    D::Taloscontainer,
                    D::TaloscontainerMachined,
                ],
            ),
            CD::TalosCri => Def::new(self, [D::Etcd, D::Kubelet]),
            CD::Pod => Def::new(self, [D::Pod, D::PodPrivileged]),
            CD::KubeControlPlane => Def::new(
                self,
                [D::KubeApiserver, D::KubeControllerManager, D::KubeScheduler],
            ),
            CD::Taloscontainer => Def::new(self, [D::Taloscontainer, D::TaloscontainerMachined]),
            CD::Containerd => Def::new(self, [D::SystemContainerd, D::PodCRIContainerd]),
            CD::OverlayMounter => Def::new(self, [D::Initramfs, D::Init]),
            CD::McsExempt => Def::new(
                self,
                [D::Init, D::PodCRIContainerd, D::Kubelet, D::PodPrivileged],
            ),
            CD::Hypervisor => Def::new(
                self,
                [
                    D::Virtlogd,
                    D::Virtlockd,
                    D::Virtqemud,
                    D::Virtstoraged,
                    D::Svirt,
                    D::SvirtTcg,
                ],
            ),
            CD::Workload => Def::new(
                self,
                [
                    D::Pod,
                    D::PodPrivileged,
                    D::Taloscontainer,
                    D::TaloscontainerMachined,
                    D::Debug,
                    // Extension services without a domain of their own.
                    D::UnconfinedContainer,
                    // Those with one.
                    D::Tailscaled,
                    D::Cloudflared,
                    D::Nebula,
                    D::Zerotier,
                    D::Netbird,
                    D::Newt,
                    D::Bird,
                    D::Lldpd,
                    D::QemuGuestAgent,
                    D::Vmtoolsd,
                    D::MetalAgent,
                    D::XenGuestAgent,
                    D::HypervKvp,
                    D::HypervVss,
                    D::Upsmon,
                    D::Iscsid,
                    D::Multipathd,
                    D::Rpcbind,
                    D::RpcStatd,
                    D::Cachefilesd,
                    D::ZfsService,
                    D::NvidiaPersistenced,
                    D::NvidiaFabricmanager,
                    D::SociSnapshotter,
                    D::StargzSnapshotter,
                    D::Virtlogd,
                    D::Virtlockd,
                    D::Virtqemud,
                    D::Virtstoraged,
                    D::NfsServer,
                ],
            ),
            // Not device_t, which nodes are relabelled away from.
            CD::DeviceFile => Def::new(
                self,
                [
                    D::RtcDevice,
                    D::MtdDevice,
                    D::WdtDevice,
                    D::TpmDevice,
                    D::NvidiaDevice,
                    D::NeuronDevice,
                    D::KvmDevice,
                    D::TapDevice,
                    D::NullDevice,
                ],
            ),
            // Not lib_t: shared libraries are mapped into a process, not
            // executed as one.
            CD::Executable => Def::new(
                self,
                [
                    // The executables of Talos itself and its host binaries.
                    D::InitExec,
                    D::BinExec,
                    D::UdevExec,
                    D::ModprobeExec,
                    D::ContainerdExec,
                    // Plugins, under /opt.
                    D::CniPlugin,
                    D::ContainerdPlugin,
                    // Container images: the system containerd's, the CRI
                    // containerd's, and rootfses the CRI labeled.
                    D::SystemVar,
                    D::ContainerdState,
                    D::PodFile,
                    // Binaries extensions put under /usr/local/bin, such as
                    // QEMU.
                    D::Usr,
                ],
            ),
            CD::Filesystem => Def::new(
                self,
                [
                    // Filesystems that store labels, and the root.
                    D::Fs,
                    D::Rootfs,
                    // Directories that are mounts of their own.
                    D::System,
                    D::SystemState,
                    D::Ephemeral,
                    D::Run,
                    D::Opt,
                    D::CniConf,
                    D::CniPlugin,
                    D::ContainerdPlugin,
                    // Filesystems in memory.
                    D::Tmpfs,
                    D::Ramfs,
                    D::Hugetlbfs,
                    D::Devfs,
                    D::Devpts,
                    // The kernel's interfaces.
                    D::Sysfs,
                    D::SysModule,
                    D::Bpf,
                    D::Debugfs,
                    D::Cgroup,
                    D::Selinuxfs,
                    D::Procfs,
                    D::ProcCmdline,
                    D::ProcSysctl,
                    D::Securityfs,
                    D::Tracefs,
                    D::Efivarfs,
                    D::AnonInodefs,
                    D::BinfmtMisc,
                    D::Bdev,
                    D::Configfs,
                    D::Futexfs,
                    D::Infinibandeventfs,
                    D::Inotifyfs,
                    D::Nfsd,
                    D::Nsfs,
                    D::Pstore,
                    D::RpcPipefs,
                    D::Usbfs,
                    // Filesystems that don't store labels.
                    D::Autofs,
                    D::FuseFs,
                    D::ForeignFs,
                    D::IsoFs,
                    D::SysvFs,
                    D::NetworkFs,
                    D::VmblockFs,
                ],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every process is on the host or in a container, and none is both.
    #[test]
    fn host_and_container_split_any_p() {
        let host = CD::Host.definition().domains;
        let container = CD::Container.definition().domains;

        assert!(host.is_disjoint(&container));
        assert_eq!(
            host.union(&container).copied().collect::<HashSet<_>>(),
            CD::AnyProcessDomain.definition().domains
        );
    }

    /// Every CRI container is a pod, part of the control plane or a CRI
    /// system container, and none is more than one of them.
    #[test]
    fn pod_control_plane_and_cri_system_container_split_cri_container_p() {
        let pod = CD::Pod.definition().domains;
        let control_plane = CD::KubeControlPlane.definition().domains;
        let system = CD::CriSystemContainer.definition().domains;

        assert!(pod.is_disjoint(&control_plane));
        assert!(pod.is_disjoint(&system));
        assert!(control_plane.is_disjoint(&system));
        assert_eq!(
            pod.into_iter()
                .chain(control_plane)
                .chain(system)
                .collect::<HashSet<_>>(),
            CD::CriContainer.definition().domains
        );
    }

    /// Every CRI system container is part of Talos itself or a
    /// `ContainerConfig` container, and none is both.
    #[test]
    fn talos_cri_and_taloscontainer_split_cri_system_container_p() {
        let talos_cri = CD::TalosCri.definition().domains;
        let taloscontainer = CD::Taloscontainer.definition().domains;

        assert!(talos_cri.is_disjoint(&taloscontainer));
        assert_eq!(
            talos_cri
                .union(&taloscontainer)
                .copied()
                .collect::<HashSet<_>>(),
            CD::CriSystemContainer.definition().domains
        );
    }

    /// The hypervisor holds every virtual machine.
    #[test]
    fn hypervisor_holds_svirt_p() {
        assert!(
            CD::Svirt
                .definition()
                .domains
                .is_subset(&CD::Hypervisor.definition().domains)
        );
    }

    /// Every composite domain's definition builds without panicking.
    #[test]
    fn every_composite_domain_builds() {
        for composite in CD::iter() {
            composite.definition();
        }
    }

    /// Every composite domain's definition compiles to CIL without panicking.
    #[test]
    fn every_composite_domain_compiles() {
        for composite in CD::iter() {
            composite.definition().rules();
        }
    }
}
