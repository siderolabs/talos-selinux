// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The conditional bucket: policy in force only while a boolean is on, or
//! off.

use crate::{booleans::PolicyBoolean, entities::statement::EntityStatement};

use super::{EntityPolicy, Rule};

/// `on` in force while `boolean` is on, and `off` while it is off. A rule of
/// [`EntityPolicy::conditional`](super::EntityPolicy::conditional).
///
/// Both are bucketed like any other policy. An empty `off` leaves out the
/// false branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conditional {
    boolean: PolicyBoolean,
    on: EntityPolicy,
    off: EntityPolicy,
}

impl Conditional {
    /// `on`, in force only while `boolean` is on.
    ///
    /// # Panics
    ///
    /// When `on` has a conditional of its own: CIL does not let them nest.
    /// Lowering panics when `on` is empty.
    pub(crate) fn when(boolean: PolicyBoolean, on: EntityPolicy) -> Conditional {
        Conditional::when_else(boolean, on, EntityPolicy::default())
    }

    /// `on` in force while `boolean` is on, and `off` while it is off.
    ///
    /// # Panics
    ///
    /// When either has a conditional of its own: CIL does not let them nest.
    /// Lowering panics when `on` is empty.
    pub(crate) fn when_else(
        boolean: PolicyBoolean,
        on: EntityPolicy,
        off: EntityPolicy,
    ) -> Conditional {
        assert!(
            on.conditional.is_empty() && off.conditional.is_empty(),
            "conditional on {boolean} nests another conditional"
        );

        Conditional { boolean, on, off }
    }
}

impl Rule for Conditional {
    fn statements(&self) -> Vec<EntityStatement> {
        let on = self.on.entity_statements();
        let off = self.off.entity_statements();

        vec![if off.is_empty() {
            EntityStatement::boolean_if(self.boolean, on)
        } else {
            EntityStatement::boolean_if_else(self.boolean, on, off)
        }]
    }
}
