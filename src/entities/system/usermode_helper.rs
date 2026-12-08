//! Kernel usermode helpers.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        capability::CapabilityPermissions, capability2::Capability2Permissions,
        dir::DirPermissions, fd::FdPermissions, file::FilePermissions, key::KeyPermissions,
        process::ProcessPermissions, process2::Process2Permissions,
        sock_file::SockFilePermissions, system::SystemPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement, system::service_entry},
};

/// Kernel usermode helpers.
///
/// The kernel spawns every usermode helper (request_module() as
/// /sbin/modprobe, orderly_poweroff() as /sbin/poweroff) by executing
/// machined, which dispatches on argv[0].
pub(super) struct UsermodeHelper;

impl Entity for UsermodeHelper {
    fn statements(&self) -> Vec<EntityStatement> {
        [
            service_entry(Domain::UsermodeHelper, Domain::InitExec),
            vec![
                // The policy is loaded after the kernel has started
                // init, so the only init_exec_t the kernel executes is
                // the usermode helper.
                EntityStatement::allow(
                    Domain::Kernel,
                    Domain::InitExec,
                    [FilePermissions::Execute],
                ),
                EntityStatement::process_transition(
                    Domain::Kernel,
                    Domain::InitExec,
                    Domain::UsermodeHelper,
                ),
                // Full control of the helper, including the transition.
                EntityStatement::allow(
                    Domain::Kernel,
                    Domain::UsermodeHelper,
                    ProcessPermissions::iter(),
                ),
                // init is on the NOSUID rootfs squashfs, and kernel_t
                // isn't a service, so it doesn't get this from the
                // service rules.
                EntityStatement::allow(
                    Domain::Kernel,
                    Domain::UsermodeHelper,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Use the file descriptors the kernel hands the helper.
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Kernel,
                    [FdPermissions::Use],
                ),
                // The modprobe helper checks that a kernel thread
                // spawned it, through /proc/<ppid>/stat (subset: file,
                // dir).
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Kernel,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Kernel,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Talk to machined, for module parameters and shutdown:
                // write the socket file (subset: sock_file)...
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::MachineSocket,
                    [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                ),
                // ...and connect to the domain listening on it.
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Init,
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
                // The modprobe helper loads the module itself.
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Module,
                    [SystemPermissions::ModuleLoad],
                ),
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Target::SelfDomain,
                    [CapabilityPermissions::SysModule],
                ),
                // Module signature verification searches the kernel's
                // keyrings.
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Kernel,
                    [KeyPermissions::Search],
                ),
                // Log to /dev/kmsg, which is opened read-write.
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Target::SelfDomain,
                    [Capability2Permissions::Syslog],
                ),
                EntityStatement::allow(
                    Domain::UsermodeHelper,
                    Domain::Kernel,
                    [SystemPermissions::SyslogRead],
                ),
            ],
        ]
        .concat()
    }
}
