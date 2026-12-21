// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to the SELinux policy itself.
//!
//! What every process may read of the policy is in the `AllProcesses`
//! composite entity.

use crate::{
    classes::permissions::security::SecurityPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{EntityPolicy, kernel::KernelAccess},
    },
};

/// Access to the SELinux policy itself.
pub(super) struct Selinux;

impl Entity for Selinux {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            kernel: vec![
                // The initramfs init and machined set booleans and policy
                // parameters.
                KernelAccess::allow(
                    D::Initramfs,
                    D::Security,
                    [
                        SecurityPermissions::SetBool,
                        SecurityPermissions::SetSecParam,
                    ],
                ),
                KernelAccess::allow(
                    D::Init,
                    D::Security,
                    [
                        SecurityPermissions::SetBool,
                        SecurityPermissions::SetSecParam,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}
