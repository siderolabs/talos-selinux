// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Composite entities: rules that apply to every domain of a composite
//! domain, such as what every process (`any_p`) or every pod (`pod_p`) may
//! do.
//!
//! Each composite entity's rules take its composite domain as their
//! source, and are declared in a module of their own. Rules for a single
//! domain belong to that domain's own entity instead.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::policy::EntityPolicy,
    object::PolicyObject,
};

use self::CompositeEntityDefinition as Def;

/// Rules shared by every domain of a composite domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
#[allow(unused)]
pub(crate) enum CompositeEntity {}

/// The policy a composite entity contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(unused)]
pub(crate) struct CompositeEntityDefinition {
    entity: CompositeEntity,
    policy: EntityPolicy,
}

impl CompileCILRules for CompositeEntityDefinition {
    fn rules(&self) -> Vec<CILStatement> {
        self.policy.rules()
    }
}

impl PolicyObject for CompositeEntity {
    type Definition = CompositeEntityDefinition;

    /// The policy this composite entity contributes.
    fn definition(self) -> Def {
        match self {}
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every composite entity's definition builds without panicking.
    #[test]
    fn every_composite_entity_builds() {
        for entity in CompositeEntity::iter() {
            entity.definition();
        }
    }

    /// Every composite entity's definition compiles to CIL without
    /// panicking.
    #[test]
    fn every_composite_entity_compiles() {
        for entity in CompositeEntity::iter() {
            #[allow(unused)]
            entity.definition().rules();
        }
    }
}
