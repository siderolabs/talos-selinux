// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to KVM, for pods that run virtual machines (KubeVirt's
//! virt-launcher, Kata Containers, Firecracker).
//!
//! Everything here is in force only while the [`PodKvm`](Boolean::PodKvm)
//! boolean is on.

use crate::{
    booleans::Boolean,
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the KVM device node, behind the [`PodKvm`](Boolean::PodKvm)
/// boolean.
pub(super) struct Kvm;

impl Entity for Kvm {
    fn statements(&self) -> Vec<ES> {
        vec![ES::boolean_if(
            Boolean::PodKvm,
            // VMs and vCPUs are created with ioctls on /dev/kvm. The VM and
            // vCPU file descriptors those return are anonymous inodes, not
            // this node.
            [ES::allow(
                CD::Pod,
                D::KvmDevice,
                [
                    ChrFilePermissions::GetAttr,
                    ChrFilePermissions::Open,
                    ChrFilePermissions::Read,
                    ChrFilePermissions::Write,
                    ChrFilePermissions::Ioctl,
                ],
            )],
        )]
    }
}
