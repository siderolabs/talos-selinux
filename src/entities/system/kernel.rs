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
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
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
            ES::exec(D::Kernel, D::ModprobeExec, ExecInto::Auto(D::Udev)),
            vec![
                // Full control of that modprobe.
                ES::allow(
                    D::Kernel,
                    Target::Domain(D::Udev),
                    ProcessPermissions::iter(),
                ),
                // modprobe is on the NOSUID rootfs squashfs, and kernel_t
                // isn't a service, so it doesn't get this from the service
                // rules.
                ES::allow(
                    D::Kernel,
                    Target::Domain(D::Udev),
                    [Process2Permissions::NoSuidTransition],
                ),
            ],
            // Run the usermode helpers, which are machined dispatching on
            // argv[0]. The policy is loaded after the kernel has started
            // init, so the only init_exec_t the kernel executes is a helper.
            ES::exec(D::Kernel, D::InitExec, ExecInto::Auto(D::UsermodeHelper)),
            vec![
                // Full control of the helper.
                ES::allow(D::Kernel, D::UsermodeHelper, ProcessPermissions::iter()),
                // init is on the NOSUID rootfs squashfs too.
                ES::allow(
                    D::Kernel,
                    D::UsermodeHelper,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Load modules, and request them.
                ES::allow(
                    D::Kernel,
                    Target::Domain(D::Module),
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Request modules on its own behalf.
                ES::allow(
                    D::Kernel,
                    Target::SelfDomain,
                    [SystemPermissions::ModuleRequest],
                ),
            ],
            // Signal every process.
            ES::allow_composite(D::Kernel, CD::AnyProcessDomain, CompositePermission::Signal),
        ]
        .concat()
    }
}
