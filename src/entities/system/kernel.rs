// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kernel.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        composites::CompositePermission,
        permissions::{
            process::ProcessPermissions, process2::Process2Permissions, system::SystemPermissions,
        },
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// The kernel.
pub(super) struct Kernel;

impl Entity for Kernel {
    fn statements(&self) -> Vec<ES> {
        [
            // Run modprobe to load modules on demand. That modprobe runs in
            // udev_t, which has the module permissions.
            ES::exec(
                Domain::Kernel,
                Domain::ModprobeExec,
                ExecInto::Auto(Domain::Udev),
            ),
            vec![
                // Full control of that modprobe.
                ES::allow(
                    Domain::Kernel,
                    Target::Domain(Domain::Udev),
                    ProcessPermissions::iter(),
                ),
                // modprobe is on the NOSUID rootfs squashfs, and kernel_t
                // isn't a service, so it doesn't get this from the service
                // rules.
                ES::allow(
                    Domain::Kernel,
                    Target::Domain(Domain::Udev),
                    [Process2Permissions::NoSuidTransition],
                ),
            ],
            // Run the usermode helpers, which are machined dispatching on
            // argv[0]. The policy is loaded after the kernel has started
            // init, so the only init_exec_t the kernel executes is a helper.
            ES::exec(
                Domain::Kernel,
                Domain::InitExec,
                ExecInto::Auto(Domain::UsermodeHelper),
            ),
            vec![
                // Full control of the helper.
                ES::allow(
                    Domain::Kernel,
                    Domain::UsermodeHelper,
                    ProcessPermissions::iter(),
                ),
                // init is on the NOSUID rootfs squashfs too.
                ES::allow(
                    Domain::Kernel,
                    Domain::UsermodeHelper,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Load modules, and request them.
                ES::allow(
                    Domain::Kernel,
                    Target::Domain(Domain::Module),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Request modules on its own behalf.
                ES::allow(
                    Domain::Kernel,
                    Target::SelfDomain,
                    [SystemPermissions::ModuleRequest],
                ),
            ],
            // Signal every process.
            ES::allow_composite(
                Domain::Kernel,
                CompositeDomain::AnyProcessDomain,
                CompositePermission::Signal,
            ),
        ]
        .concat()
    }
}
