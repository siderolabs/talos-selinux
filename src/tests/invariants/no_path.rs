// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Domains that must not be able to get to others, in any number of steps.

use crate::domains::{composites::CompositeDomain as CD, domain::Domain as D};

use super::{
    Invariant, boxed,
    checks::reach::{Relation, Unreachable},
};

/// Domains that must not be able to get to others, in any number of steps.
///
/// Each says which [`Relation`]s it follows, and which domains it trusts not
/// to be used as a stepping stone. Each spells these out in full, so that it
/// can be read on its own.
pub(super) fn invariants() -> Vec<Box<dyn Invariant>> {
    boxed([
        Unreachable::between(
            "a process in a container never takes over one on the host",
            CD::Container,
            CD::Host,
        )
        .via([Relation::Exec, Relation::SetCon, Relation::Ptrace]),
        Unreachable::between(
            "pods never take over the kubelet or etcd",
            CD::Pod,
            CD::TalosCri,
        )
        .via([Relation::Exec, Relation::SetCon, Relation::Ptrace]),
        // TODO: does not hold via `Relation::WriteCode`: pods may write
        // CNI plugins, which the CRI containerd runs, and it may talk to
        // machined.
        Unreachable::between(
            "pods never get to machined, neither by taking over what may talk to it \
             nor by talking to what may",
            CD::Pod,
            D::Init,
        )
        .via([
            Relation::Exec,
            Relation::SetCon,
            Relation::Ptrace,
            Relation::Connect,
        ]),
        Unreachable::between(
            "system containers stay apart from what the CRI runs, other than through \
             machined, whose API some of them use",
            CD::SystemContainer,
            CD::CriContainer,
        )
        .via([
            Relation::Exec,
            Relation::SetCon,
            Relation::Ptrace,
            Relation::Connect,
        ])
        .avoiding(D::Init),
    ])
}
