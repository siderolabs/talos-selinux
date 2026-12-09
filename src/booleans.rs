//! Booleans: switches, flipped at run time, that turn the statements
//! conditioned on them on or off.

use std::fmt::Display;

use strum::EnumIter;

use crate::cil::{CILStatement, CompileCILRules};

/// A boolean in the Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Boolean {}

impl Display for Boolean {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {}
    }
}

/// The state a boolean starts in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BooleanDefinition {
    boolean: Boolean,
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

impl Boolean {
    /// The state this boolean starts in.
    pub(crate) fn definition(self) -> BooleanDefinition {
        match self {}
    }
}
