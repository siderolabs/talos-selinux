//! The kernel.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        file::FilePermissions, process::ProcessPermissions, process2::Process2Permissions,
        system::SystemPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// The kernel.
pub(super) struct Kernel;

impl Entity for Kernel {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![
            // Run modprobe to load modules on demand.
            EntityStatement::allow(
                Domain::Kernel,
                Target::Domain(Domain::ModprobeExec),
                [FilePermissions::Execute],
            ),
            // That modprobe runs in udev_t.
            EntityStatement::process_transition(
                Domain::Kernel,
                Domain::ModprobeExec,
                Domain::Udev,
            ),
            // Full control of that modprobe, including the transition
            // into udev_t, which has the module permissions.
            EntityStatement::allow(
                Domain::Kernel,
                Target::Domain(Domain::Udev),
                ProcessPermissions::iter(),
            ),
            // modprobe is on the NOSUID rootfs squashfs, and kernel_t isn't
            // a service, so it doesn't get this from the service rules.
            EntityStatement::allow(
                Domain::Kernel,
                Target::Domain(Domain::Udev),
                [Process2Permissions::NoSuidTransition],
            ),
            // Load modules, and request them.
            EntityStatement::allow(
                Domain::Kernel,
                Target::Domain(Domain::Module),
                [
                    SystemPermissions::ModuleLoad,
                    SystemPermissions::ModuleRequest,
                ],
            ),
            // Request modules on its own behalf.
            EntityStatement::allow(
                Domain::Kernel,
                Target::SelfDomain,
                [SystemPermissions::ModuleRequest],
            ),
        ]
    }
}
