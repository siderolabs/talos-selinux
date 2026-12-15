// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Booleans: switches, flipped at run time, that turn the statements
//! conditioned on them on or off.

use std::fmt::Display;

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    object::PolicyObject,
};

use self::BooleanDefinition as Def;

/// A boolean in the Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Boolean {}

impl Display for Boolean {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BooleanDefinition {
    boolean: Boolean,
    /// The state a boolean starts in.
    default: bool,
}

impl CompileCILRules for BooleanDefinition {
    /// The statement that declares this boolean.
    fn rules(&self) -> Vec<CILStatement> {
        vec![CILStatement::Boolean {
            boolean: self.boolean,
            default: self.default,
        }]
    }
}

impl PolicyObject for Boolean {
    type Definition = BooleanDefinition;

    /// The state this boolean starts in.
    fn definition(self) -> Def {
        match self {}
    }
}
