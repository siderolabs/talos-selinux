// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The system containerd.

use crate::{
    classes::{composites::CompositePermission, permissions::process2::Process2Permissions},
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// The system containerd.
pub(super) struct SystemContainerd;

impl Entity for SystemContainerd {
    fn statements(&self) -> Vec<ES> {
        [
            // Start apid and trustd, from machined's own executable in the
            // rootfs. Both share it, so containerd asks for each.
            [Domain::Apid, Domain::Trustd]
                .into_iter()
                .flat_map(|domain| {
                    ES::exec(
                        Domain::SystemContainerd,
                        Domain::InitExec,
                        ExecInto::Requested(domain),
                    )
                })
                .collect(),
            // Start containers from images unpacked under /system/var. The
            // talosctl debug container lands in debug_t unless containerd asks
            // for the installer.
            ES::exec(
                Domain::SystemContainerd,
                Domain::SystemVar,
                ExecInto::Auto(Domain::Debug),
            ),
            ES::exec(
                Domain::SystemContainerd,
                Domain::SystemVar,
                ExecInto::Requested(Domain::Installer),
            ),
            // Containers may run with no_new_privs, and their files may be on
            // a nosuid mount.
            vec![ES::allow(
                Domain::SystemContainerd,
                CompositeDomain::SystemContainer,
                [
                    Process2Permissions::NnpTransition,
                    Process2Permissions::NoSuidTransition,
                ],
            )],
            // Signal the containers it runs.
            ES::allow_composite(
                Domain::SystemContainerd,
                CompositeDomain::SystemContainer,
                CompositePermission::Signal,
            ),
        ]
        .concat()
    }
}
