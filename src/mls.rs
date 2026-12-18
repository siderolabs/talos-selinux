// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Multi-level security: sensitivities, and the named levels and level ranges
//! that contexts are labelled with.

use std::fmt::Display;

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    object::PolicyObject,
};

use self::LevelDefinition as Def;

/// A sensitivity in the Talos SELinux policy.
///
/// Sensitivities are ordered from lowest to highest by declaration order. The
/// `Display` impl yields the sensitivity name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Sensitivity {
    /// The only sensitivity: Talos does not separate by sensitivity.
    S0,
}

impl Display for Sensitivity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Sensitivity::S0 => write!(f, "s0"),
        }
    }
}

/// A named level in the Talos SELinux policy.
///
/// What each one is made of is declared in [`Level::definition`]. The
/// `Display` impl yields the level name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Level {
    /// The lowest level: the lowest sensitivity, with no categories.
    SystemLow,
}

impl Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Level::SystemLow => write!(f, "systemLow"),
        }
    }
}

/// What a named level is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LevelDefinition {
    level: Level,
    sensitivity: Sensitivity,
}

impl CompileCILRules for LevelDefinition {
    /// The statement that declares this level.
    fn rules(&self) -> Vec<CILStatement> {
        vec![CILStatement::Level {
            level: self.level,
            sensitivity: self.sensitivity,
        }]
    }
}

impl PolicyObject for Level {
    type Definition = LevelDefinition;

    /// What this level is made of.
    fn definition(self) -> Def {
        match self {
            Level::SystemLow => Def {
                level: self,
                sensitivity: Sensitivity::S0,
            },
        }
    }
}

/// The levels a context spans, from `low` to `high`.
///
/// The `Display` impl yields the range exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct LevelRange {
    low: Level,
    high: Level,
}

impl LevelRange {
    /// The range from `low` to `high`.
    pub(crate) const fn new(low: Level, high: Level) -> LevelRange {
        LevelRange { low, high }
    }

    /// The range made of `level` alone.
    pub(crate) const fn single(level: Level) -> LevelRange {
        LevelRange::new(level, level)
    }
}

impl Display for LevelRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "({} {})", self.low, self.high)
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every level's definition builds without panicking.
    #[test]
    fn every_level_builds() {
        for level in Level::iter() {
            level.definition();
        }
    }

    /// Every level's definition compiles to CIL without panicking.
    #[test]
    fn every_level_compiles() {
        for level in Level::iter() {
            level.definition().rules();
        }
    }
}
