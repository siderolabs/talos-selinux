//! libvirt/qemu virtual machines.

use crate::{
    classes::permissions::process::ProcessPermissions,
    domains::domain::Domain,
    entities::{
        Entity,
        statement::{EntityStatement, ExecInto},
    },
};

/// libvirt/qemu virtual machines.
pub(super) struct Virt;

impl Entity for Virt {
    fn statements(&self) -> Vec<EntityStatement> {
        [Domain::Svirt, Domain::SvirtTcg]
            .into_iter()
            .flat_map(|domain| {
                [
                    // libvirtd (virtqemud) runs as init_t, and starts QEMU in
                    // the guest's sVirt domain with setexeccon. QEMU ships in
                    // the `qemu` extension under /usr/local/bin, so it is
                    // labeled usr_t: nothing more specific matches it.
                    EntityStatement::exec(Domain::Init, Domain::Usr, ExecInto::Requested(domain)),
                    // Talos grants dyntransition alongside transition.
                    vec![EntityStatement::allow(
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
