// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use crate::entities::policy::EntityPolicy;

pub(crate) mod debug;
pub(crate) mod extension;
pub(crate) mod pod_features;
pub(crate) mod policy;
pub(crate) mod statement;
pub(crate) mod system;

/// Something that contributes rules to the policy.
pub(crate) trait Entity {
    /// The rules this entity contributes, sorted into buckets by what they
    /// let it do. Lower them with [`EntityPolicy::statements`].
    fn policy(&self) -> EntityPolicy;
}
