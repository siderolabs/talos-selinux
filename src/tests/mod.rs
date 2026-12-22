// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Testing infrastructure: an analysis of the generated policy, and the
//! security properties checked with it.
//!
//! The two halves grow along different axes:
//!
//! - [`analysis`] is the engine, organised by mechanism: the facts read off the
//!   policy, the relations built from them (how one domain comes to run code in
//!   another), the searches over those relations, and the kinds of property
//!   they check. It should rarely change; a new kind of relation or property is
//!   a deliberate addition.
//! - [`properties`] holds the instances, organised by the security boundary
//!   they protect. Each test states one thing the policy must never allow, and
//!   most additions are a new test in an existing file.
//!
//! Properties state what must not happen rather than what may: the set of
//! things the policy should allow is small and a matter of judgement, while
//! the things it must not allow are what a property can pin down.

mod analysis;
mod properties;
