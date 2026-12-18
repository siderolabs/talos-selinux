// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! SELinux users, and the roles each one may take on.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules},
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::roles::Role,
};

use self::UserDefinition as Def;

/// A user in the Talos SELinux policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum User {
    /// The only user: every process and object in Talos belongs to it.
    System,
}

impl Display for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            User::System => write!(f, "system_u"),
        }
    }
}

/// The roles a user may take on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserDefinition {
    user: User,
    roles: HashSet<Role>,
    /// The level this user gets by default.
    level: Level,
    /// The levels this user may be used at.
    range: LevelRange,
}

impl CompileCILRules for UserDefinition {
    /// The statements that declare this user and the roles it may take on.
    fn rules(&self) -> Vec<CILStatement> {
        let mut rules = vec![CILStatement::User { user: self.user }];

        rules.extend(
            Role::iter()
                .filter(|role| self.roles.contains(role))
                .map(|role| CILStatement::UserRole {
                    user: self.user,
                    role,
                }),
        );
        rules.push(CILStatement::UserLevel {
            user: self.user,
            level: self.level,
        });
        rules.push(CILStatement::UserRange {
            user: self.user,
            range: self.range,
        });

        rules
    }
}

impl PolicyObject for User {
    type Definition = UserDefinition;

    /// The roles this user may take on.
    fn definition(self) -> Def {
        match self {
            User::System => Def {
                user: self,
                roles: HashSet::from([Role::Object, Role::System]),
                level: Level::SystemLow,
                range: LevelRange::single(Level::SystemLow),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every user's definition builds without panicking.
    #[test]
    fn every_user_builds() {
        for user in User::iter() {
            user.definition();
        }
    }

    /// Every user's definition compiles to CIL without panicking.
    #[test]
    fn every_user_compiles() {
        for user in User::iter() {
            user.definition().rules();
        }
    }
}
