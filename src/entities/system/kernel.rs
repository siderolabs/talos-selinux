// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kernel.

use crate::{
    cil::Target,
    classes::permissions::{process2::Process2Permissions, system::SystemPermissions},
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, kernel::KernelAccess, processes::ProcessAccess},
    },
};

/// The kernel.
pub(super) struct Kernel;

impl Entity for Kernel {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Run modprobe to load modules on demand. That modprobe runs
                // in udev_t, which has the module permissions.
                Exec::auto(D::Kernel, D::ModprobeExec, D::Udev),
                // Run the usermode helpers, which are machined dispatching on
                // argv[0]. The policy is loaded after the kernel has started
                // init, so the only init_exec_t the kernel executes is a
                // helper.
                Exec::auto(D::Kernel, D::InitExec, D::UsermodeHelper),
            ],
            processes: vec![
                // Full control of that modprobe.
                ProcessAccess::control(D::Kernel, D::Udev),
                // modprobe is on the NOSUID rootfs squashfs, and kernel_t
                // isn't a service, so it doesn't get this from the service
                // rules.
                ProcessAccess::allow(D::Kernel, D::Udev, [Process2Permissions::NoSuidTransition]),
                // Full control of the helper.
                ProcessAccess::control(D::Kernel, D::UsermodeHelper),
                // init is on the NOSUID rootfs squashfs too.
                ProcessAccess::allow(
                    D::Kernel,
                    D::UsermodeHelper,
                    [Process2Permissions::NoSuidTransition],
                ),
                // Signal every process.
                ProcessAccess::signal(D::Kernel, CD::AnyProcessDomain),
            ],
            kernel: vec![
                // Load modules, and request them.
                KernelAccess::allow(
                    D::Kernel,
                    D::Module,
                    [
                        SystemPermissions::ModuleLoad,
                        SystemPermissions::ModuleRequest,
                    ],
                ),
                // Request modules on its own behalf.
                KernelAccess::allow(
                    D::Kernel,
                    Target::SelfDomain,
                    [SystemPermissions::ModuleRequest],
                ),
            ],
            ..Default::default()
        }
    }
}
