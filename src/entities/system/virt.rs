// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! libvirt/qemu virtual machines.

use crate::{
    classes::permissions::process::ProcessPermissions,
    domains::domain::Domain as D,
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, filesystem::FilesystemAccess,
            processes::ProcessAccess,
        },
    },
};

/// libvirt/qemu virtual machines.
pub(super) struct Virt;

impl Entity for Virt {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // libvirtd (virtqemud) runs as init_t, and starts QEMU in the
            // guest's sVirt domain with setexeccon. QEMU ships in the `qemu`
            // extension under /usr/local/bin, so it is labeled usr_t: nothing
            // more specific matches it.
            exec: vec![
                Exec::requested(D::Init, D::Usr, D::Svirt),
                Exec::requested(D::Init, D::Usr, D::SvirtTcg),
            ],
            // Talos grants dyntransition alongside transition.
            processes: vec![
                ProcessAccess::allow(D::Init, D::Svirt, [ProcessPermissions::DynTransition]),
                ProcessAccess::allow(D::Init, D::SvirtTcg, [ProcessPermissions::DynTransition]),
            ],
            devices: vec![
                // QEMU creates the VM and its vCPUs with ioctls on /dev/kvm.
                // Only svirt_t: svirt_tcg_t emulates the CPU in software and
                // never opens it.
                DeviceAccess::read_write_chr(D::Svirt, D::KvmDevice),
            ],
            filesystem: vec![
                // When libvirt gives QEMU a private /dev, it creates the node
                // on tmpfs and copies the label of the host node onto it.
                FilesystemAccess::associate(D::KvmDevice, D::Tmpfs),
            ],
            ..Default::default()
        }
    }
}
