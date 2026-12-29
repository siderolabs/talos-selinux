// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The forms the analysis puts a policy in, each made from the one before it
//! and holding less, in a shape easier to ask questions of:
//!
//! | Form | Holds | Leaves out |
//! | --- | --- | --- |
//! | [`AbstractPolicy`](abstract_policy::AbstractPolicy) | CIL, its booleans still switches | nothing |
//! | [`ResolvedPolicy`](resolved_policy::ResolvedPolicy) | the CIL in force in one state of the booleans | what is not in force |
//! | [`AccessPolicy`](access_policy::AccessPolicy) | who may do what to whom | everything but allow rules |
//!
//! The first two keep their CIL in a [`normal_form`].

pub(crate) mod abstract_policy;
pub(crate) mod access_policy;
mod normal_form;
pub(crate) mod resolved_policy;
