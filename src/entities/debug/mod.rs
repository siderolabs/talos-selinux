// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Debug entities: more permissive access, for testing on development builds.
//!
//! Debug entities are only in the policy of a development build (the
//! `development` feature), and every statement they contribute is in force
//! only while the [`Debug`](Boolean::Debug) boolean is on. Their statements
//! may not hold boolean conditionals of their own: CIL does not let them nest.
//!
//! Each one's statements are in a module of their own.

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::statement::EntityStatement as ES,
    object::PolicyObject,
};

use self::DebugEntityDefinition as Def;

/// Permissive access for testing, granted only on development builds while
/// the [`Debug`](Boolean::Debug) boolean is on.
///
/// The statements each one contributes are declared in its own module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
#[allow(unused)]
pub(crate) enum DebugEntity {}

/// The statements a debug entity contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(unused)]
pub(crate) struct DebugEntityDefinition {
    entity: DebugEntity,
    statements: Vec<ES>,
}

impl CompileCILRules for DebugEntityDefinition {
    fn rules(&self) -> Vec<CILStatement> {
        vec![]
    }
}

impl PolicyObject for DebugEntity {
    type Definition = DebugEntityDefinition;

    /// The statements this debug entity contributes.
    fn definition(self) -> Def {
        match self {}
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every debug entity's definition builds without panicking.
    #[test]
    fn every_debug_entity_builds() {
        for entity in DebugEntity::iter() {
            entity.definition();
        }
    }

    /// Every debug entity's definition compiles to CIL without panicking.
    #[test]
    fn every_debug_entity_compiles() {
        for entity in DebugEntity::iter() {
            #[allow(unused)]
            entity.definition().rules();
        }
    }
}
