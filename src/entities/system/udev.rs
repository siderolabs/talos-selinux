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
            blk_file::BlkFilePermissions, cap_userns::CapUsernsPermissions,
            capability::CapabilityPermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
            fd::FdPermissions, file::FilePermissions, key::KeyPermissions,
            lnk_file::LnkFilePermissions, sem::SemPermissions, sock_file::SockFilePermissions,
            system::SystemPermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        statement::{CreateAs, EntityStatement as ES, ExecInto},
    },
};

/// udevd.
pub(super) struct Udev;

impl Entity for Udev {
    fn statements(&self) -> Vec<ES> {
        [
            // Run udevadm, modprobe, dmsetup and other host binaries in
            // udev_t. machined starts udevd, and the kernel and machined
            // start modprobe, in udev_t.
            ES::exec(D::Udev, D::UdevExec, ExecInto::Own),
            ES::exec(D::Udev, D::ModprobeExec, ExecInto::Own),
            ES::exec(D::Udev, D::BinExec, ExecInto::Own),
            // What udev creates in /run is udev_run_t. Sockets are left out:
            // the control socket should be udev_socket_t wherever udev
            // creates it.
            //
            // TODO: `(typetransition udev_t not_udev_socket_t sock_file
            // udev_socket_t)` needs an attribute for every type but
            // udev_socket_t.
            ES::create(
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
                CreateAs::Auto(D::UdevRun),
            ),
            vec![
                // Use the file descriptors the kernel hands modprobe.
                ES::allow(D::Udev, Target::Domain(D::Kernel), [FdPermissions::Use]),
                // ioctl on libraries (subset: file).
                ES::allow(D::Udev, Target::Domain(D::Lib), [FilePermissions::Ioctl]),
                // Read the modules (subset: file, dir).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Module),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Module),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Load the modules, and request them.
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Module),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // CAP_SYS_MODULE, in the initial user namespace...
                ES::allow(
                    D::Udev,
                    Target::SelfDomain,
                    [CapabilityPermissions::SysModule],
                ),
                // ...and in any other.
                ES::allow(
                    D::Udev,
                    Target::SelfDomain,
                    [CapUsernsPermissions::SysModule],
                ),
                // Loading a module from memory rather than a file, and
                // requesting one, are checked against the kernel's label.
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Kernel),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Read the rules files (subset: file, dir).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevRules),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevRules),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Ioctl,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Rules can set module parameters (subset: file, dir).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::SysModule),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::SysModule),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Relabel device nodes away from the generic device_t
                // (subset: chr_file, blk_file).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Device),
                    [ChrFilePermissions::RelabelFrom],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Device),
                    [BlkFilePermissions::RelabelFrom],
                ),
                // TODO: `(allow udev_t device_f (fs_classes (rw relabelto)))`,
                // which lets udev relabel device nodes to their specific
                // types, needs the device_f file attribute.
                //
                // Manage the runtime files (subset: file, dir, lnk_file).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevRun),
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
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevRun),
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
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevRun),
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                // Manage the control socket (subset: sock_file).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::UdevSocket),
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
                ES::allow(
                    D::Udev,
                    Target::Domain(D::MdadmRun),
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
                ES::allow(
                    D::Udev,
                    Target::Domain(D::MdadmRun),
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
                // Manage device properties from rules (subset: file, dir,
                // lnk_file).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Sysfs),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Sysfs),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Sysfs),
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Detect containers through machined's /proc/1 entries
                // (subset: file, dir, lnk_file).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Init),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Init),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Init),
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Manage the cgroups of the commands udev runs (subset: file,
                // dir).
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Cgroup),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Cgroup),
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
                // Search the kernel's keyrings.
                ES::allow(D::Udev, Target::Domain(D::Kernel), [KeyPermissions::Search]),
                // dmsetup reads the system's IPC limits.
                ES::allow(
                    D::Udev,
                    Target::Domain(D::Kernel),
                    [SystemPermissions::IpcInfo],
                ),
                // dmsetup synchronises over semaphores, including ones other
                // processes created.
                ES::allow(
                    D::Udev,
                    Target::CompositeDomain(CD::AnyProcessDomain),
                    SemPermissions::iter(),
                ),
                // TODO: udev.cil also lets udev_rules_t, udev_hwdb_t,
                // udev_run_t and mdadm_run_t associate with tmpfs_t (and
                // udev_rules_t with itself). Those describe objects rather
                // than an entity's access, so they need a home of their own.
            ],
        ]
        .concat()
    }
}
