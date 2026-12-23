// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The analysis engine: what the generated policy lets each domain do, and
//! the properties checked against it.
//!
//! | Module | Holds |
//! | --- | --- |
//! | [`facts`] | the policy's rules, with composites and `self` expanded, under one boolean assignment |
//! | [`relations`] | the ways one domain comes to run code in another, in tiers |
//! | [`reach`] | searches over those: where a domain can get to, and what can get to it |
//! | [`assert`] | the kinds of property a test can state |
//! | [`configurations`] | strategies for picking which of the 2^n configurations to check |
//! | [`domains`] | the sets of domains properties are stated over |
//!
//! [`check`] checks a property of the policy with every extension service and
//! policy feature, under every assignment of its booleans. Because rules only
//! ever add access, a property that says something can never happen and holds
//! there holds for every configuration as well; `config_invariance` checks
//! that the configurations really do only add to one another.

mod booleans;
mod domains;
