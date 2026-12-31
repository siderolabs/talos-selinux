// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! udevd.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        ObjectClass,
        permissions::{
            cap_userns::CapUsernsPermissions, capability::CapabilityPermissions,
            chr_file::ChrFilePermissions, dir::DirPermissions, file::FilePermissions,
            key::KeyPermissions, lnk_file::LnkFilePermissions, sem::SemPermissions,
            sock_file::SockFilePermissions, system::SystemPermissions,
            udp_socket::UdpSocketPermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, create::Create, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, network::Network,
            privileges::Privilege, processes::ProcessAccess, relabel::Relabel,
        },
    },
};

/// udevd.
pub(super) struct Udev;

impl Entity for Udev {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // Run udevadm, modprobe, dmsetup and other host binaries in
            // udev_t. machined starts udevd, and the kernel and machined
            // start modprobe, in udev_t.
            exec: vec![
                Exec::own(D::Udev, D::UdevExec),
                Exec::own(D::Udev, D::ModprobeExec),
                Exec::own(D::Udev, D::BinExec),
            ],
            processes: vec![
                // Use the file descriptors the kernel hands modprobe.
                ProcessAccess::use_fds(D::Udev, D::Kernel),
            ],
            privileges: vec![
                // CAP_SYS_MODULE, in the initial user namespace...
                Privilege::allow(D::Udev, [CapabilityPermissions::SysModule]),
                // ...and in any other.
                Privilege::allow(D::Udev, [CapUsernsPermissions::SysModule]),
            ],
            files: vec![
                // ioctl on libraries.
                FileAccess::allow(D::Udev, D::Lib, [FilePermissions::Ioctl]),
                // Read the modules.
                FileAccess::allow(
                    D::Udev,
                    D::Module,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Module,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Read the rules files.
                FileAccess::allow(
                    D::Udev,
                    D::UdevRules,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::UdevRules,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Ioctl,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Rules can set module parameters.
                FileAccess::allow(
                    D::Udev,
                    D::SysModule,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::SysModule,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Manage the runtime files.
                FileAccess::allow(
                    D::Udev,
                    D::UdevRun,
                    [
                        FilePermissions::Create,
                        FilePermissions::GetAttr,
                        FilePermissions::Lock,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Rename,
                        FilePermissions::Unlink,
                        FilePermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::UdevRun,
                    [
                        DirPermissions::AddName,
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::RemoveName,
                        DirPermissions::Search,
                        DirPermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::UdevRun,
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                // Manage the control socket.
                FileAccess::allow(
                    D::Udev,
                    D::UdevSocket,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                        SockFilePermissions::Write,
                    ],
                ),
                // TODO: `(typetransition udev_t run_t dir "mdadm"
                // mdadm_run_t)`, which labels the /run/mdadm that mdadm
                // creates, needs named transitions. Until then it is
                // udev_run_t.
                //
                // mdadm manages /run/mdadm, and the map, lock and temporary
                // files in it.
                FileAccess::allow(
                    D::Udev,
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
                    D::Udev,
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
                // Manage device properties from rules.
                FileAccess::allow(
                    D::Udev,
                    D::Sysfs,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Sysfs,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Sysfs,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Detect containers through machined's /proc/1 entries.
                FileAccess::allow(
                    D::Udev,
                    D::Init,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Init,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Init,
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Manage the cgroups of the commands udev runs.
                FileAccess::allow(
                    D::Udev,
                    D::Cgroup,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                FileAccess::allow(
                    D::Udev,
                    D::Cgroup,
                    [
                        DirPermissions::AddName,
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Ioctl,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::RemoveName,
                        DirPermissions::Rmdir,
                        DirPermissions::Search,
                        DirPermissions::Write,
                    ],
                ),
            ],
            create: vec![
                // What udev creates in /run is udev_run_t. Sockets are left
                // out: the control socket should be udev_socket_t wherever
                // udev creates it.
                //
                // TODO: that transition needs an attribute for every type but
                // udev_socket_t.
                Create::auto(
                    D::Udev,
                    D::Run,
                    [
                        ObjectClass::File,
                        ObjectClass::Dir,
                        ObjectClass::LnkFile,
                        ObjectClass::ChrFile,
                        ObjectClass::BlkFile,
                        ObjectClass::FifoFile,
                    ],
                    D::UdevRun,
                ),
            ],
            relabel: vec![
                // Relabel device nodes from the generic device_t to their
                // specific types.
                Relabel::between(D::Udev, D::Devfs, CD::DeviceFile),
            ],
            devices: vec![
                // Apply the owner, group and mode udev rules give /dev/kvm
                // (typically root:kvm 0660 or 0666).
                DeviceAccess::allow(
                    D::Udev,
                    D::KvmDevice,
                    [ChrFilePermissions::GetAttr, ChrFilePermissions::SetAttr],
                ),
            ],
            ipc: vec![
                // dmsetup synchronises over semaphores, including ones other
                // processes created.
                Ipc::allow(D::Udev, CD::AnyProcessDomain, SemPermissions::iter()),
            ],
            network: vec![
                // Query and configure network interfaces with ioctls, which
                // take a socket. It never sends anything over it.
                Network::allow(
                    D::Udev,
                    Target::SelfDomain,
                    [UdpSocketPermissions::Create, UdpSocketPermissions::Ioctl],
                ),
            ],
            kernel: vec![
                // Load the modules, and request them.
                KernelAccess::allow(
                    D::Udev,
                    D::Module,
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Loading a module from memory rather than a file, and
                // requesting one, are checked against the kernel's label.
                KernelAccess::allow(
                    D::Udev,
                    D::Kernel,
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Search the kernel's keyrings.
                KernelAccess::allow(D::Udev, D::Kernel, [KeyPermissions::Search]),
                // dmsetup reads the system's IPC limits.
                KernelAccess::allow(D::Udev, D::Kernel, [SystemPermissions::IpcInfo]),
            ],
            filesystem: vec![
                // Some rules and hwdb files are on tmpfs, as is /run, where
                // udev and mdadm keep their runtime files.
                FilesystemAccess::associate(D::UdevRules, D::Tmpfs),
                FilesystemAccess::associate(D::UdevRules, D::UdevRules),
                FilesystemAccess::associate(D::UdevHwdb, D::Tmpfs),
                FilesystemAccess::associate(D::UdevRun, D::Tmpfs),
                FilesystemAccess::associate(D::MdadmRun, D::Tmpfs),
                // It labels /dev/null and /dev/zero in place, on devtmpfs.
                FilesystemAccess::associate(D::NullDevice, D::Devfs),
            ],
            ..Default::default()
        }
    }
}
