use strum::IntoEnumIterator;

use crate::domains::Domain;

mod classes;
mod domains;
mod features;
mod rules;

fn main() {
    for domain in Domain::iter() {
        for rule in domain.definition().rules() {
            println!("{rule}");
        }
    }
}
