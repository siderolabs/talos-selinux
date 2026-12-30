// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The kinds of [`Invariant`](super::Invariant), and how each is checked.
//!
//! | Module | Holds |
//! | --- | --- |
//! | [`never`] | no rule grants something |
//! | [`reach`] | one domain has no path to another |

pub(super) mod never;
pub(super) mod reach;
