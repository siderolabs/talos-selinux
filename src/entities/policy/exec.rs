// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The exec bucket: what an entity runs, and the domain each runs in.

use crate::{
    domains::domain::Domain,
    entities::statement::{EntityStatement, ExecInto},
};

use super::Rule;

/// `source` running `executable`, with the process ending up in the domain
/// `into` names. A rule of [`EntityPolicy::exec`](super::EntityPolicy::exec).
///
/// See [`EntityStatement::exec`] for the rules it lowers to, and when
/// lowering panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exec {
    pub(crate) source: Domain,
    pub(crate) executable: Domain,
    pub(crate) into: ExecInto,
}

impl Exec {
    /// `source` runs `executable` in its own domain.
    pub(crate) fn own(source: Domain, executable: Domain) -> Exec {
        Exec {
            source,
            executable,
            into: ExecInto::Own,
        }
    }

    /// `source` runs `executable` in `into`, which a type transition picks.
    pub(crate) fn auto(source: Domain, executable: Domain, into: Domain) -> Exec {
        Exec {
            source,
            executable,
            into: ExecInto::Auto(into),
        }
    }

    /// `source` runs `executable` in `into`, which it asks for with
    /// `setexeccon`.
    pub(crate) fn requested(source: Domain, executable: Domain, into: Domain) -> Exec {
        Exec {
            source,
            executable,
            into: ExecInto::Requested(into),
        }
    }
}

impl Rule for Exec {
    fn statements(&self) -> Vec<EntityStatement> {
        EntityStatement::exec(self.source, self.executable, self.into)
    }
}
