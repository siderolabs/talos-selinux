// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use crate::{cil::CompileCILRules, policy::Policy};

mod booleans;
mod cil;
mod classes;
mod domains;
mod entities;
mod features;
mod filesystems;
mod mls;
mod object;
mod policy;
mod policycaps;
mod rbac;
mod sids;

fn main() {
    for rule in Policy::new().rules() {
        println!("{rule}");
    }
}
