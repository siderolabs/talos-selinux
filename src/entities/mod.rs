// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use crate::entities::{conditional::Conditional, policy::EntityPolicy};

pub(crate) mod composites;
pub(crate) mod conditional;
pub(crate) mod debug;
pub(crate) mod extension;
pub(crate) mod policy;
pub(crate) mod policy_features;
pub(crate) mod statement;
pub(crate) mod system;

/// Something that contributes rules to the policy.
pub(crate) trait Entity {
    /// The rules this entity contributes that are always in force, sorted
    /// into buckets by what they let it do.
    fn policy(&self) -> EntityPolicy;

    /// The policy this entity contributes that is in force only while a
    /// boolean is on (or off).
    fn conditionals(&self) -> Vec<Conditional> {
        vec![]
    }
}
