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
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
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
            ES::exec(Domain::Udev, Domain::UdevExec, ExecInto::Own),
            ES::exec(Domain::Udev, Domain::ModprobeExec, ExecInto::Own),
            ES::exec(Domain::Udev, Domain::BinExec, ExecInto::Own),
            vec![
                // Use the file descriptors the kernel hands modprobe.
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Kernel),
                    [FdPermissions::Use],
                ),
                // ioctl on libraries (subset: file).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Lib),
                    [FilePermissions::Ioctl],
                ),
                // Read the modules (subset: file, dir).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Module),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Module),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Load the modules, and request them.
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Module),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // CAP_SYS_MODULE, in the initial user namespace...
                ES::allow(
                    Domain::Udev,
                    Target::SelfDomain,
                    [CapabilityPermissions::SysModule],
                ),
                // ...and in any other.
                ES::allow(
                    Domain::Udev,
                    Target::SelfDomain,
                    [CapUsernsPermissions::SysModule],
                ),
                // Loading a module from memory rather than a file, and
                // requesting one, are checked against the kernel's label.
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Kernel),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Read the rules files (subset: file, dir).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::UdevRules),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Map,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::UdevRules),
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
                    Domain::Udev,
                    Target::Domain(Domain::SysModule),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::SysModule),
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
                    Domain::Udev,
                    Target::Domain(Domain::Device),
                    [ChrFilePermissions::RelabelFrom],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Device),
                    [BlkFilePermissions::RelabelFrom],
                ),
                // TODO: `(allow udev_t device_f (fs_classes (rw relabelto)))`,
                // which lets udev relabel device nodes to their specific
                // types, needs the device_f file attribute.
                //
                // What udev creates in /run is udev_run_t.
                ES::type_transition(
                    Domain::Udev,
                    Domain::Run,
                    ObjectClass::File,
                    Domain::UdevRun,
                ),
                ES::type_transition(Domain::Udev, Domain::Run, ObjectClass::Dir, Domain::UdevRun),
                ES::type_transition(
                    Domain::Udev,
                    Domain::Run,
                    ObjectClass::LnkFile,
                    Domain::UdevRun,
                ),
                ES::type_transition(
                    Domain::Udev,
                    Domain::Run,
                    ObjectClass::ChrFile,
                    Domain::UdevRun,
                ),
                ES::type_transition(
                    Domain::Udev,
                    Domain::Run,
                    ObjectClass::BlkFile,
                    Domain::UdevRun,
                ),
                ES::type_transition(
                    Domain::Udev,
                    Domain::Run,
                    ObjectClass::FifoFile,
                    Domain::UdevRun,
                ),
                // TODO: `(typetransition udev_t not_udev_socket_t sock_file
                // udev_socket_t)`, which labels the control socket wherever
                // udev creates it, needs an attribute for every type but
                // udev_socket_t.
                //
                // Add entries to /run, before they transition to udev_run_t.
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Run),
                    [DirPermissions::AddName, DirPermissions::Write],
                ),
                // Manage the runtime files (subset: file, dir, lnk_file).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::UdevRun),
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
                    Domain::Udev,
                    Target::Domain(Domain::UdevRun),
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
                    Domain::Udev,
                    Target::Domain(Domain::UdevRun),
                    [
                        LnkFilePermissions::Create,
                        LnkFilePermissions::GetAttr,
                        LnkFilePermissions::Read,
                        LnkFilePermissions::Unlink,
                    ],
                ),
                // Manage the control socket (subset: sock_file).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::UdevSocket),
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
                    Domain::Udev,
                    Target::Domain(Domain::MdadmRun),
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
                    Domain::Udev,
                    Target::Domain(Domain::MdadmRun),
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
                    Domain::Udev,
                    Target::Domain(Domain::Sysfs),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Sysfs),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Sysfs),
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Detect containers through machined's /proc/1 entries
                // (subset: file, dir, lnk_file).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Init),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Init),
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Init),
                    [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                ),
                // Manage the cgroups of the commands udev runs (subset: file,
                // dir).
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Cgroup),
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Ioctl,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Write,
                    ],
                ),
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Cgroup),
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
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Kernel),
                    [KeyPermissions::Search],
                ),
                // dmsetup reads the system's IPC limits.
                ES::allow(
                    Domain::Udev,
                    Target::Domain(Domain::Kernel),
                    [SystemPermissions::IpcInfo],
                ),
                // dmsetup synchronises over semaphores, including ones other
                // processes created.
                ES::allow(
                    Domain::Udev,
                    Target::CompositeDomain(CompositeDomain::AnyProcessDomain),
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
