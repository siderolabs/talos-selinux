// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Writing Container Device Interface (CDI) specs, for pods that hand out
//! devices through them: DRA drivers and device plugins.
//!
//! Everything here is in force only while the [`PodCdi`](Boolean::PodCdi)
//! boolean is on. The CRI containerd reads the specs regardless, which is in
//! its own system entity.

use crate::{
    booleans::PolicyBoolean,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, files::FileAccess},
    },
};

/// Writing the CDI specs in /var/run/cdi, behind the
/// [`PodCdi`](Boolean::PodCdi) boolean.
pub(super) struct Cdi;

impl Entity for Cdi {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodCdi,
                EntityPolicy {
                    files: vec![
                        // Write specs, to a temporary file renamed into
                        // place, and remove them.
                        FileAccess::manage(CD::Pod, D::CdiRun),
                        // The CDI library also watches the directory, to
                        // keep its cache of the specs fresh.
                        FileAccess::read(CD::Pod, D::CdiRun),
                        // The kubelet checks the type of the hostPath volume
                        // these pods mount /var/run/cdi through.
                        FileAccess::read(D::Kubelet, D::CdiRun),
                    ],
                    ..Default::default()
                },
            )],
            ..Default::default()
        }
    }
}
