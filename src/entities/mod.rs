// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use crate::entities::statement::EntityStatement;

pub(crate) mod debug;
pub(crate) mod extension;
pub(crate) mod pod_features;
// No entity builds its statements from an EntityPolicy yet.
#[allow(unused)]
pub(crate) mod policy;
pub(crate) mod statement;
pub(crate) mod system;

/// Something that contributes statements to the policy.
pub(crate) trait Entity {
    /// The statements this entity contributes.
    fn statements(&self) -> Vec<EntityStatement>;
}
