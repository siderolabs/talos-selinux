// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The initramfs init, before it switches root.

use crate::{
    classes::permissions::process2::Process2Permissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, exec::Exec, processes::ProcessAccess},
    },
};

/// The initramfs init, which loads the policy and then executes machined.
pub(super) struct Initramfs;

impl Entity for Initramfs {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            exec: vec![
                // Execute machined (/usr/bin/init) once the policy is loaded,
                // which moves PID 1 from initramfs_t into init_t.
                Exec::auto(D::Initramfs, D::InitExec, D::Init),
            ],
            processes: vec![
                // Full control of machined.
                ProcessAccess::control(D::Initramfs, D::Init),
                // init_exec_t is on the NOSUID rootfs squashfs.
                ProcessAccess::allow(
                    D::Initramfs,
                    D::Init,
                    [Process2Permissions::NoSuidTransition],
                ),
                // machined keeps the descriptors the initramfs init opened,
                // such as the console.
                ProcessAccess::use_fds(D::Init, D::Initramfs),
            ],
            ..Default::default()
        }
    }
}
