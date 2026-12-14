// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Policy objects: the named things a policy is made of, each declared by a
//! definition looked up from it.

/// A named object in the policy: a user, role, domain, entity and the like.
pub(crate) trait PolicyObject {
    /// What this object is made of.
    type Definition;

    /// This object's definition.
    fn definition(self) -> Self::Definition;
}
