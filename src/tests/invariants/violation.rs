// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The ways a policy can violate an invariant.

use std::{error::Error, fmt::Display};

use crate::{cil::CILStatement, classes::Permission, domains::domain::Domain};

use super::checks::reach::Edge;

/// One way a policy violates an invariant.
///
/// Two policies that violate it in the same way have equal violations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Violation {
    /// `source` has `permission` on `target`.
    Granted {
        source: Domain,
        target: Domain,
        permission: Permission,
        /// The rule granting it.
        rule: CILStatement,
    },
    /// `from` has a path to another domain, along `edges`.
    Path { from: Domain, edges: Vec<Edge> },
}

impl Violation {
    /// The outcome of a check that found `violations`: an error, unless there
    /// are none.
    pub(super) fn outcome(violations: Vec<Violation>) -> Result<(), Vec<Violation>> {
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

impl Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Violation::Granted {
                source,
                target,
                permission,
                rule,
            } => write!(
                f,
                "{source} has {} {permission} on {target}: {rule}",
                permission.class()
            ),
            Violation::Path { from, edges } => {
                write!(f, "{from}")?;
                for edge in edges {
                    write!(f, " {edge}")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for Violation {}
