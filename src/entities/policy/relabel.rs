// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The relabel bucket: the type changes an entity makes to filesystem
//! objects.

use crate::{cil::Target, domains::domain::Domain, entities::statement::EntityStatement};

use super::Rule;

/// `relabeler` changing filesystem objects from `from` to `to`. A rule of
/// [`EntityPolicy::relabel`](super::EntityPolicy::relabel).
///
/// See [`EntityStatement::relabel`] for the rules it lowers to, and when
/// lowering panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Relabel {
    pub(crate) relabeler: Domain,
    pub(crate) from: Target,
    pub(crate) to: Target,
}

impl Relabel {
    /// `relabeler` changes filesystem objects from `from` to `to`.
    pub(crate) fn between(
        relabeler: Domain,
        from: impl Into<Target>,
        to: impl Into<Target>,
    ) -> Relabel {
        Relabel {
            relabeler,
            from: from.into(),
            to: to.into(),
        }
    }

    /// `relabeler` changes filesystem objects from the first type of each
    /// pair to the second: one relabel per pair.
    pub(crate) fn pairs<F: Into<Target>, T: Into<Target>>(
        relabeler: Domain,
        pairs: impl IntoIterator<Item = (F, T)>,
    ) -> Vec<Relabel> {
        pairs
            .into_iter()
            .map(|(from, to)| Relabel::between(relabeler, from, to))
            .collect()
    }
}

impl Rule for Relabel {
    fn statements(&self) -> Vec<EntityStatement> {
        EntityStatement::relabel(self.relabeler, self.from, self.to)
    }
}
