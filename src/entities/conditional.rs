// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Conditionals: policy in force only while a boolean is on, or off.
//!
//! An [`Entity`](super::Entity) contributes these next to its
//! [`EntityPolicy`], not inside it. CIL does not let conditionals nest, and
//! since an [`EntityPolicy`] cannot hold one, neither can a [`Conditional`].

use crate::{
    booleans::PolicyBoolean,
    cil::{CILStatement, CompileCILRules},
    entities::policy::EntityPolicy,
};

/// `on` in force while `boolean` is on, and `off` while it is off.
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
    /// When `on` is empty.
    pub(crate) fn when(boolean: PolicyBoolean, on: EntityPolicy) -> Conditional {
        assert!(
            on != EntityPolicy::default(),
            "conditional on {boolean} holds no policy while on"
        );

        Conditional {
            boolean,
            on,
            off: EntityPolicy::default(),
        }
    }

    /// `on` in force while `boolean` is on, and `off` while it is off.
    ///
    /// # Panics
    ///
    /// When either is empty. Use [`Conditional::when`] for a conditional
    /// with nothing in force while `boolean` is off.
    #[allow(unused)]
    pub(crate) fn when_else(
        boolean: PolicyBoolean,
        on: EntityPolicy,
        off: EntityPolicy,
    ) -> Conditional {
        assert!(
            off != EntityPolicy::default(),
            "conditional on {boolean} holds no policy while off"
        );

        Conditional {
            off,
            ..Conditional::when(boolean, on)
        }
    }
}

impl CompileCILRules for Conditional {
    /// The one `booleanif` this conditional compiles to.
    fn rules(&self) -> Vec<CILStatement> {
        vec![CILStatement::BooleanIf {
            boolean: self.boolean,
            true_statements: self.on.rules(),
            false_statements: self.off.rules(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domains::domain::Domain as D, entities::policy::exec::Exec};

    /// A policy of one rule: udevd running `executable` in its own domain.
    fn runs(executable: D) -> EntityPolicy {
        EntityPolicy {
            exec: vec![Exec::own(D::Udev, executable)],
            ..Default::default()
        }
    }

    #[test]
    fn when_wraps_the_whole_policy() {
        let on = runs(D::UdevExec);

        assert_eq!(
            Conditional::when(PolicyBoolean::PodKvm, on.clone()).rules(),
            [CILStatement::BooleanIf {
                boolean: PolicyBoolean::PodKvm,
                true_statements: on.rules(),
                false_statements: vec![],
            }]
        );
    }

    #[test]
    fn when_else_fills_both_branches() {
        let on = runs(D::UdevExec);
        let off = runs(D::ModprobeExec);

        assert_eq!(
            Conditional::when_else(PolicyBoolean::PodKvm, on.clone(), off.clone()).rules(),
            [CILStatement::BooleanIf {
                boolean: PolicyBoolean::PodKvm,
                true_statements: on.rules(),
                false_statements: off.rules(),
            }]
        );
    }

    #[test]
    #[should_panic(expected = "holds no policy while on")]
    fn empty_on_panics() {
        Conditional::when(PolicyBoolean::PodKvm, EntityPolicy::default());
    }

    #[test]
    #[should_panic(expected = "holds no policy while off")]
    fn empty_off_panics() {
        Conditional::when_else(
            PolicyBoolean::PodKvm,
            runs(D::UdevExec),
            EntityPolicy::default(),
        );
    }
}
