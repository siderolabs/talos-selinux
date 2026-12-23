// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to KVM, for pods that run virtual machines (KubeVirt's
//! virt-launcher, Kata Containers, Firecracker).
//!
//! Everything here is in force only while the [`PodKvm`](Boolean::PodKvm)
//! boolean is on.

use crate::{
    booleans::PolicyBoolean,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, devices::DeviceAccess},
    },
};

/// Access to the KVM device node, behind the [`PodKvm`](Boolean::PodKvm)
/// boolean.
pub(super) struct Kvm;

impl Entity for Kvm {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodKvm,
                EntityPolicy {
                    devices: vec![
                        // VMs and vCPUs are created with ioctls on /dev/kvm.
                        // The VM and vCPU file descriptors those return are
                        // anonymous inodes, not this node.
                        DeviceAccess::read_write_chr(CD::Pod, D::KvmDevice),
                    ],
                    ..Default::default()
                },
            )],
            ..Default::default()
        }
    }
}
