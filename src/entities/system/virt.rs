// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! libvirt/qemu virtual machines.

use crate::{
    classes::permissions::process::ProcessPermissions,
    domains::domain::Domain,
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// libvirt/qemu virtual machines.
pub(super) struct Virt;

impl Entity for Virt {
    fn statements(&self) -> Vec<ES> {
        [Domain::Svirt, Domain::SvirtTcg]
            .into_iter()
            .flat_map(|domain| {
                [
                    // libvirtd (virtqemud) runs as init_t, and starts QEMU in
                    // the guest's sVirt domain with setexeccon. QEMU ships in
                    // the `qemu` extension under /usr/local/bin, so it is
                    // labeled usr_t: nothing more specific matches it.
                    ES::exec(Domain::Init, Domain::Usr, ExecInto::Requested(domain)),
                    // Talos grants dyntransition alongside transition.
                    vec![ES::allow(
                        Domain::Init,
                        domain,
                        [ProcessPermissions::DynTransition],
                    )],
                ]
                .concat()
            })
            .collect()
    }
}
