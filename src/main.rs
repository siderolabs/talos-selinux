use crate::{cil::CompileCILRules, policy::Policy};

mod cil;
mod classes;
mod domains;
mod entities;
mod features;
mod mls;
mod policy;
mod rbac;
mod sids;

fn main() {
    for rule in Policy::new().rules() {
        println!("{rule}");
    }
}
