// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Testing infrastructure: an analysis of the generated policy, and the
//! invariants checked with it.
//!
//! The two halves grow along different axes:
//!
//! - [`engine`] models the policy: its variants, and the forms each is put in
//!   to be checked. It should rarely change.
//! - [`invariants`] holds what is checked, a list for each category. Each
//!   invariant states one thing the policy must never allow, and most
//!   additions are a new entry in an existing list.
//!
//! Invariants state what must not happen rather than what may: the set of
//! things the policy should allow is small and a matter of judgement, while
//! the things it must not allow are what an invariant can pin down.

mod engine;
mod invariants;
