// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Kernel usermode helpers.

use crate::{
    cil::Target,
    classes::permissions::{
        capability::CapabilityPermissions, capability2::Capability2Permissions,
        dir::DirPermissions, fd::FdPermissions, file::FilePermissions, key::KeyPermissions,
        sock_file::SockFilePermissions, system::SystemPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement as ES},
};

/// Kernel usermode helpers.
///
/// The kernel spawns every usermode helper (request_module() as
/// /sbin/modprobe, orderly_poweroff() as /sbin/poweroff) by executing
/// machined, which dispatches on argv[0]. That transition is the kernel's.
pub(super) struct UsermodeHelper;

impl Entity for UsermodeHelper {
    fn statements(&self) -> Vec<ES> {
        vec![
            // Use the file descriptors the kernel hands the helper.
            ES::allow(Domain::UsermodeHelper, Domain::Kernel, [FdPermissions::Use]),
            // The modprobe helper checks that a kernel thread spawned it,
            // through /proc/<ppid>/stat (subset: file, dir).
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Kernel,
                [
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                ],
            ),
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Kernel,
                [
                    DirPermissions::GetAttr,
                    DirPermissions::Open,
                    DirPermissions::Read,
                    DirPermissions::Search,
                ],
            ),
            // Talk to machined, for module parameters and shutdown: write
            // the socket file (subset: sock_file)...
            ES::allow(
                Domain::UsermodeHelper,
                Domain::MachineSocket,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            // ...and connect to the domain listening on it.
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Init,
                [UnixStreamSocketPermissions::ConnectTo],
            ),
            // The modprobe helper loads the module itself.
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Module,
                [SystemPermissions::ModuleLoad],
            ),
            ES::allow(
                Domain::UsermodeHelper,
                Target::SelfDomain,
                [CapabilityPermissions::SysModule],
            ),
            // Module signature verification searches the kernel's keyrings.
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Kernel,
                [KeyPermissions::Search],
            ),
            // Log to /dev/kmsg, which is opened read-write.
            ES::allow(
                Domain::UsermodeHelper,
                Target::SelfDomain,
                [Capability2Permissions::Syslog],
            ),
            ES::allow(
                Domain::UsermodeHelper,
                Domain::Kernel,
                [SystemPermissions::SyslogRead],
            ),
        ]
    }
}
