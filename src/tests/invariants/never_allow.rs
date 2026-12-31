// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access no rule may grant.

use crate::{
    classes::{
        ObjectClass, Permission,
        permissions::{
            capability::CapabilityPermissions as Capability, file::FilePermissions as File,
            process::ProcessPermissions as Process, process2::Process2Permissions as Process2,
            security::SecurityPermissions as Security, sock_file::SockFilePermissions as SockFile,
            system::SystemPermissions as System,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    tests::engine::domains::Domains,
};

use super::{Invariant, boxed, checks::never::Never};

/// Access no rule may grant.
///
/// Each invariant spells out its domains in full, even where several share
/// them, so that it can be read on its own.
pub(super) fn invariants() -> Vec<Box<dyn Invariant>> {
    boxed([
        Never::allow(
            "nothing replaces the loaded policy, or stops enforcing it",
            Domains::all(),
            Domains::all(),
            [Security::LoadPolicy, Security::SetEnforce],
        ),
        Never::allow(
            "only machined and the initramfs switch booleans or tune the security server",
            Domains::all().difference(D::Init).difference(D::Initramfs),
            Domains::all(),
            [Security::SetBool, Security::SetSecParam],
        ),
        Never::allow(
            "only the kernel, machined, udevd and the usermode helpers load kernel modules",
            Domains::all()
                .difference(D::Kernel)
                .difference(D::Init)
                .difference(D::Udev)
                .difference(D::UsermodeHelper),
            Domains::all(),
            [System::ModuleLoad],
        ),
        Never::allow(
            "only the kernel, machined, udevd and the usermode helpers hold CAP_SYS_MODULE",
            Domains::all()
                .difference(D::Kernel)
                .difference(D::Init)
                .difference(D::Udev)
                .difference(D::UsermodeHelper),
            Domains::all(),
            [Capability::SysModule],
        ),
        Never::allow(
            "only machined boots another kernel",
            Domains::all().difference(D::Init),
            Domains::all(),
            [System::KexecImageLoad, System::KexecInitramfsLoad],
        ),
        Never::allow(
            "host executables, libraries and kernel modules are never modified, \
             nor is anything else passed off as one",
            Domains::all(),
            Domains::from(D::InitExec)
                .union(D::BinExec)
                .union(D::UdevExec)
                .union(D::ModprobeExec)
                .union(D::ContainerdExec)
                .union(D::Lib)
                .union(D::Module),
            [
                File::Write,
                File::Append,
                File::Create,
                File::SetAttr,
                File::RelabelTo,
            ],
        ),
        Never::allow(
            "no container traces any process, not even its own",
            CD::Container,
            Domains::all(),
            [Process::Ptrace],
        ),
        Never::allow(
            "pods never change domain, neither by executing a file nor by asking to",
            CD::Pod,
            Domains::all(),
            [
                Permission::from(Process::Transition),
                Process::DynTransition.into(),
                Process::SetExec.into(),
                Process::SetCurrent.into(),
                Process2::NnpTransition.into(),
                Process2::NoSuidTransition.into(),
            ],
        ),
        Never::allow(
            "Talos containers never change domain, neither by executing a file nor by asking to",
            CD::Taloscontainer,
            Domains::all(),
            [
                Permission::from(Process::Transition),
                Process::DynTransition.into(),
                Process::SetExec.into(),
                Process::SetCurrent.into(),
                Process2::NnpTransition.into(),
                Process2::NoSuidTransition.into(),
            ],
        ),
        Never::allow(
            "virtual machines never change domain, neither by executing a file nor by asking to",
            CD::Svirt,
            Domains::all(),
            [
                Permission::from(Process::Transition),
                Process::DynTransition.into(),
                Process::SetExec.into(),
                Process::SetCurrent.into(),
                Process2::NnpTransition.into(),
                Process2::NoSuidTransition.into(),
            ],
        ),
        Never::allow(
            "only etcd and machined touch etcd's keys and data",
            Domains::all().difference(D::Etcd).difference(D::Init),
            Domains::from(D::EtcdPki).union(D::EtcdData),
            [File::Open, File::Read, File::Write, File::Append],
        ),
        Never::allow(
            "only machined and the initramfs touch the machine config",
            Domains::all().difference(D::Init).difference(D::Initramfs),
            D::SystemState,
            [File::Open, File::Read, File::Write, File::Append],
        ),
        Never::allow(
            "pods never talk to the APIs that control the node",
            CD::Pod,
            Domains::from(D::MachineSocket)
                .union(D::SysContainerdSocket)
                .union(D::PodContainerdSocket),
            [SockFile::Write],
        ),
        Never::allow(
            "pods have no access at all to sensitive system state.",
            CD::Pod,
            Domains::from(D::EtcdPki)
                .union(D::EtcdData)
                .union(D::K8sConf)
                .union(CD::KubeControlPlane)
                .union(D::KubeApiserverConfig)
                .union(D::KubeControllerManagerConfig)
                .union(D::KubeSchedulerConfig),
            [
                ObjectClass::File,
                ObjectClass::Dir,
                ObjectClass::LnkFile,
                ObjectClass::ChrFile,
                ObjectClass::BlkFile,
                ObjectClass::SockFile,
                ObjectClass::FifoFile,
            ]
            .into_iter()
            .flat_map(Vec::<Permission>::from),
        ),
        Never::allow(
            "libvirt and its virtual machines have no access at all to sensitive system state",
            CD::Hypervisor,
            Domains::from(D::EtcdPki)
                .union(D::EtcdData)
                .union(D::K8sConf)
                .union(CD::KubeControlPlane)
                .union(D::KubeApiserverConfig)
                .union(D::KubeControllerManagerConfig)
                .union(D::KubeSchedulerConfig),
            [
                ObjectClass::File,
                ObjectClass::Dir,
                ObjectClass::LnkFile,
                ObjectClass::ChrFile,
                ObjectClass::BlkFile,
                ObjectClass::SockFile,
                ObjectClass::FifoFile,
            ]
            .into_iter()
            .flat_map(Vec::<Permission>::from),
        ),
        Never::allow(
            "Talos containers have no access at all to to sensitive system state",
            CD::Taloscontainer,
            Domains::from(D::EtcdPki)
                .union(D::EtcdData)
                .union(D::K8sConf)
                .union(CD::KubeControlPlane)
                .union(D::KubeApiserverConfig)
                .union(D::KubeControllerManagerConfig)
                .union(D::KubeSchedulerConfig),
            [
                ObjectClass::File,
                ObjectClass::Dir,
                ObjectClass::LnkFile,
                ObjectClass::ChrFile,
                ObjectClass::BlkFile,
                ObjectClass::SockFile,
                ObjectClass::FifoFile,
            ]
            .into_iter()
            .flat_map(Vec::<Permission>::from),
        ),
        Never::allow(
            "only the kubelet and machined talk to the CRI containerd",
            Domains::all()
                .difference(D::Kubelet)
                .difference(D::Init)
                .difference(D::PodCRIContainerd),
            D::PodContainerdSocket,
            [SockFile::Write],
        ),
        Never::allow(
            "only machined talks to the system containerd",
            Domains::all()
                .difference(D::Init)
                .difference(D::SystemContainerd),
            D::SysContainerdSocket,
            [SockFile::Write],
        ),
    ])
}
