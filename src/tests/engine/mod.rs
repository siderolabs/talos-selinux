// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The analysis engine: what the generated policy lets each domain do.
//!
//! | Module | Holds |
//! | --- | --- |
//! | [`booleans`] | the states of the policy's booleans |
//! | [`domains`] | the sets of domains invariants are stated over |
//! | [`policy_forms`] | the forms the analysis puts a policy in |
//! | [`variants`] | the policies to check |

mod booleans;
pub(crate) mod domains;
pub(crate) mod policy_forms;
pub(crate) mod variants;
