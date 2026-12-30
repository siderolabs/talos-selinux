// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! What must hold of every policy the generator can produce.
//!
//! Each [`InvariantCategory`] lists its invariants in a module of its own. To
//! add an [`Invariant`], add it to one of those lists; it is then checked on
//! every variant of the policy.

use std::fmt::Display;

use strum::EnumIter;

use super::engine::policy_forms::access_policy::AccessPolicy;

use self::violation::Violation;

mod checks;
mod never_allow;
mod no_path;
mod violation;

/// Something that must hold of every policy.
///
/// Its [`Display`] states exactly what is checked, where its
/// [`description`](Invariant::description) says what that is for.
trait Invariant: Display {
    /// What must hold, in words.
    fn description(&self) -> &'static str;

    /// Whether `policy` holds to the invariant, or else every way it violates
    /// it.
    fn check(&self, policy: &AccessPolicy) -> Result<(), Vec<Violation>>;
}

/// A kind of invariant. Every category here is checked.
#[derive(Debug, Clone, Copy, EnumIter)]
enum InvariantCategory {
    /// Access no rule may grant.
    NeverAllow,
    /// Domains that must not be able to get to others, in any number of steps.
    NoPath,
}

impl InvariantCategory {
    /// Every invariant of this category.
    fn invariants(self) -> Vec<Box<dyn Invariant>> {
        match self {
            InvariantCategory::NeverAllow => never_allow::invariants(),
            InvariantCategory::NoPath => no_path::invariants(),
        }
    }
}

impl Display for InvariantCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvariantCategory::NeverAllow => write!(f, "never allow"),
            InvariantCategory::NoPath => write!(f, "no path"),
        }
    }
}

/// `invariants`, each boxed, for [`InvariantCategory::invariants`].
fn boxed<I: Invariant + 'static>(
    invariants: impl IntoIterator<Item = I>,
) -> Vec<Box<dyn Invariant>> {
    invariants
        .into_iter()
        .map(|invariant| Box::new(invariant) as Box<dyn Invariant>)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use strum::IntoEnumIterator;

    use super::*;
    use crate::tests::engine::variants::{Variant, variants};

    /// Every invariant of every category holds of every variant of the policy.
    ///
    /// Checks them all before failing, and reports each violation once, with
    /// the variants it is in.
    #[test]
    fn every_invariant_holds() {
        let variants: Vec<(Variant, AccessPolicy)> = variants()
            .map(|variant| {
                let policy = AccessPolicy::from(variant.policy());
                (variant, policy)
            })
            .collect();

        let mut report = String::new();
        for category in InvariantCategory::iter() {
            for invariant in category.invariants() {
                let violations = violations(invariant.as_ref(), &variants);
                if violations.is_empty() {
                    continue;
                }

                writeln!(
                    report,
                    "\n{category}: {}\n  {invariant}",
                    invariant.description()
                )
                .unwrap();
                for (violation, found_in) in violations {
                    writeln!(
                        report,
                        "    {violation}\n      in {} of {} variants, such as the {}",
                        found_in.len(),
                        variants.len(),
                        found_in[0]
                    )
                    .unwrap();
                }
            }
        }

        assert!(report.is_empty(), "invariants violated:\n{report}");
    }

    /// Each violation of `invariant`, in the order first found, with the
    /// variants it is in.
    fn violations<'a>(
        invariant: &dyn Invariant,
        variants: &'a [(Variant, AccessPolicy)],
    ) -> Vec<(Violation, Vec<&'a Variant>)> {
        let mut violations: Vec<(Violation, Vec<&Variant>)> = vec![];
        for (variant, policy) in variants {
            let Err(found) = invariant.check(policy) else {
                continue;
            };
            for violation in found {
                match violations.iter_mut().find(|(found, _)| *found == violation) {
                    Some((_, found_in)) => found_in.push(variant),
                    None => violations.push((violation, vec![variant])),
                }
            }
        }
        violations
    }

    /// Every category has invariants.
    #[test]
    fn no_category_is_empty() {
        for category in InvariantCategory::iter() {
            assert!(
                !category.invariants().is_empty(),
                "{category} has no invariants"
            );
        }
    }
}
