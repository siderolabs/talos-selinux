// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Kernel usermode helpers.

use crate::{
    classes::permissions::{
        capability::CapabilityPermissions, capability2::Capability2Permissions,
        dir::DirPermissions, file::FilePermissions, key::KeyPermissions, system::SystemPermissions,
    },
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, files::FileAccess, ipc::Ipc, kernel::KernelAccess, privileges::Privilege,
            processes::ProcessAccess,
        },
    },
};

/// Kernel usermode helpers.
///
/// The kernel spawns every usermode helper (request_module() as
/// /sbin/modprobe, orderly_poweroff() as /sbin/poweroff) by executing
/// machined, which dispatches on argv[0]. That transition is the kernel's.
pub(super) struct UsermodeHelper;

impl Entity for UsermodeHelper {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            processes: vec![
                // Use the file descriptors the kernel hands the helper.
                ProcessAccess::use_fds(D::UsermodeHelper, D::Kernel),
            ],
            privileges: vec![
                // The modprobe helper loads the module itself.
                Privilege::allow(D::UsermodeHelper, [CapabilityPermissions::SysModule]),
                // Log to /dev/kmsg, which is opened read-write.
                Privilege::allow(D::UsermodeHelper, [Capability2Permissions::Syslog]),
            ],
            files: vec![
                // The modprobe helper checks that a kernel thread spawned it,
                // through /proc/<ppid>/stat (subset: file, dir).
                FileAccess::allow(
                    D::UsermodeHelper,
                    D::Kernel,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    D::UsermodeHelper,
                    D::Kernel,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
            ],
            ipc: vec![
                // Talk to machined, for module parameters and shutdown.
                Ipc::connect_stream(D::UsermodeHelper, D::Init, D::MachineSocket),
            ],
            kernel: vec![
                // The modprobe helper loads the module itself.
                KernelAccess::allow(
                    D::UsermodeHelper,
                    D::Module,
                    [SystemPermissions::ModuleLoad],
                ),
                // Module signature verification searches the kernel's
                // keyrings.
                KernelAccess::allow(D::UsermodeHelper, D::Kernel, [KeyPermissions::Search]),
                // Log to /dev/kmsg, which is opened read-write.
                KernelAccess::allow(
                    D::UsermodeHelper,
                    D::Kernel,
                    [SystemPermissions::SyslogRead],
                ),
            ],
            ..Default::default()
        }
    }
}
