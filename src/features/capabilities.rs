// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::collections::HashSet;

use crate::classes::permissions::{
    capability::CapabilityPermissions, capability2::Capability2Permissions,
};

/// The Linux capabilities a domain may use.
///
/// Granted through `self` rules on the `capability` and `capability2` classes,
/// and, with `userns`, the same rules on `cap_userns` and `cap2_userns`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Capabilities {
    /// Capabilities 0 to 31.
    pub(crate) capability: HashSet<CapabilityPermissions>,
    /// Capabilities 32 and up.
    pub(crate) capability2: HashSet<Capability2Permissions>,
    /// Also grant these capabilities in user namespaces other than the initial one.
    pub(crate) userns: bool,
}
