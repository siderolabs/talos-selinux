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
