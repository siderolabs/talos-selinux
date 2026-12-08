//! SELinux users, and the roles each one may take on.

use std::{collections::HashSet, fmt::Display};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules},
    mls::{Level, LevelRange},
    rbac::roles::Role,
};

/// A user in the Talos SELinux policy.
///
/// The roles each one may take on are declared in [`User::definition`].
/// The `Display` impl yields the user name exactly as it appears in CIL.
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

impl UserDefinition {
    /// The roles this user may take on.
    pub(crate) fn roles(&self) -> &HashSet<Role> {
        &self.roles
    }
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

impl User {
    /// The roles this user may take on.
    pub(crate) fn definition(self) -> UserDefinition {
        match self {
            User::System => UserDefinition {
                user: self,
                roles: HashSet::from([Role::Object, Role::System]),
                level: Level::SystemLow,
                range: LevelRange::single(Level::SystemLow),
            },
        }
    }
}
