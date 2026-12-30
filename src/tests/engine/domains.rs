// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Sets of domains a property is stated over.

use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    sync::LazyLock,
};

use strum::IntoEnumIterator;

use crate::{
    cil::Source,
    domains::{composites::CompositeDomain, domain::Domain},
    object::PolicyObject,
};

/// A set of domains, built with set operations out of domains, composite
/// domains and other sets:
///
/// ```ignore
/// Domains::from(CD::AnyProcessDomain).difference(CD::Pod)
/// ```
///
/// A composite stands for the domains its definition lists: the same ones the
/// policy puts in its type attribute.
#[derive(Debug, Clone)]
pub(crate) struct Domains {
    domains: HashSet<Domain>,
    /// How the set was built, such as `any_p - pod_p`, for messages.
    description: Description,
}

/// How a set was built.
#[derive(Debug, Clone)]
struct Description {
    text: String,
    /// The operation that built it last, if any: a set built by an
    /// operation is parenthesised where it is an operand of another.
    operation: Option<Operation>,
}

impl Description {
    fn new_nop(text: impl Display) -> Self {
        Self {
            text: text.to_string(),
            operation: None,
        }
    }

    /// This description as an operand of `operation`: parenthesised when an
    /// operation built it, unless that operation is `operation` itself, which
    /// reads the same either way when it is on the left.
    fn operand(&self, operation: Operation) -> String {
        match self.operation {
            Some(built) if built != operation => format!("({})", self.text),
            _ => self.text.clone(),
        }
    }
}

/// A set operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Union,
    Intersection,
    Difference,
    Complement,
}

impl Operation {
    /// The symbol for this operation in a description.
    fn symbol(self) -> &'static str {
        match self {
            Operation::Union => "|",
            Operation::Intersection => "&",
            Operation::Difference => "-",
            Operation::Complement => "!",
        }
    }
}

impl Domains {
    /// No domains.
    #[allow(unused)]
    pub(crate) fn empty() -> Self {
        Self {
            domains: HashSet::new(),
            description: Description::new_nop("{}"),
        }
    }

    /// Every domain in the policy, processes and objects alike.
    pub(crate) fn all() -> Self {
        Self {
            domains: Domain::iter().collect(),
            description: Description::new_nop("*"),
        }
    }

    /// The domains in this set or in `other`.
    pub(crate) fn union(self, other: impl Into<Domains>) -> Domains {
        let other = other.into();
        let domains = self.domains.union(&other.domains).copied().collect();
        self.combine(Operation::Union, other, domains)
    }

    /// The domains in both this set and `other`.
    pub(crate) fn intersection(self, other: impl Into<Domains>) -> Domains {
        let other = other.into();
        let domains = self.domains.intersection(&other.domains).copied().collect();
        self.combine(Operation::Intersection, other, domains)
    }

    /// The domains in this set but not in `other`.
    pub(crate) fn difference(self, other: impl Into<Domains>) -> Domains {
        let other = other.into();
        let domains = self.domains.difference(&other.domains).copied().collect();
        self.combine(Operation::Difference, other, domains)
    }

    /// Every domain in the policy that is not in this set.
    ///
    /// That includes the domains of objects, not only processes: for the
    /// processes outside a set, take [`difference`](Domains::difference)
    /// from `any_p` instead.
    #[allow(unused)]
    pub(crate) fn complement(self) -> Domains {
        let domains = Domain::iter()
            .filter(|domain| !self.domains.contains(domain))
            .collect();
        let text = format!("!{}", self.description.operand(Operation::Complement));
        Domains {
            domains,
            description: Description {
                text,
                operation: Some(Operation::Complement),
            },
        }
    }

    /// The set `operation` makes of this set and `other`: `domains`.
    fn combine(self, operation: Operation, other: Domains, domains: HashSet<Domain>) -> Domains {
        let text = format!(
            "{} {} {}",
            self.description.operand(operation),
            operation.symbol(),
            // The right operand is parenthesised whatever built it, so that
            // `a - (b - c)` keeps its parentheses.
            other.description.operand(Operation::Complement),
        );
        Domains {
            domains,
            description: Description {
                text,
                operation: Some(operation),
            },
        }
    }

    /// The domains in this set.
    pub(crate) fn domains(&self) -> &HashSet<Domain> {
        &self.domains
    }

    /// Whether `domain` is in this set.
    pub(crate) fn contains(&self, domain: Domain) -> bool {
        self.domains.contains(&domain)
    }
}

impl From<Domain> for &'static Domains {
    fn from(domain: Domain) -> Self {
        /// The set of each domain alone, built once.
        static DOMAINS: LazyLock<HashMap<Domain, Domains>> = LazyLock::new(|| {
            Domain::iter()
                .map(|domain| {
                    let domains = Domains {
                        domains: HashSet::from([domain]),
                        description: Description::new_nop(domain),
                    };
                    (domain, domains)
                })
                .collect()
        });

        &DOMAINS[&domain]
    }
}

impl From<CompositeDomain> for &'static Domains {
    fn from(composite: CompositeDomain) -> Self {
        /// The set of each composite, built once: any_p goes through the
        /// definition of every domain to find its own.
        static COMPOSITES: LazyLock<HashMap<CompositeDomain, Domains>> = LazyLock::new(|| {
            CompositeDomain::iter()
                .map(|composite| {
                    let domains = Domains {
                        domains: composite.definition().domains().clone(),
                        description: Description::new_nop(composite),
                    };
                    (composite, domains)
                })
                .collect()
        });

        &COMPOSITES[&composite]
    }
}

impl From<Domain> for Domains {
    fn from(domain: Domain) -> Self {
        <&Domains>::from(domain).clone()
    }
}

impl From<CompositeDomain> for Domains {
    fn from(composite: CompositeDomain) -> Self {
        <&Domains>::from(composite).clone()
    }
}

impl From<Source> for &'static Domains {
    fn from(source: Source) -> Self {
        match source {
            Source::Domain(domain) => domain.into(),
            Source::CompositeDomain(composite) => composite.into(),
        }
    }
}

impl Display for Domains {
    /// How the set was built, such as `any_p - pod_p`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.description.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::{composites::CompositeDomain as CD, domain::Domain as D};

    #[test]
    fn composites_hold_their_definitions() {
        assert_eq!(
            *Domains::from(CD::Pod).domains(),
            HashSet::from([D::Pod, D::PodPrivileged])
        );
    }

    #[test]
    fn operations_are_set_operations() {
        let pods = || Domains::from(CD::Pod);

        assert_eq!(
            *pods().difference(D::PodPrivileged).domains(),
            HashSet::from([D::Pod])
        );
        assert_eq!(
            *pods().intersection(CD::McsExempt).domains(),
            HashSet::from([D::PodPrivileged])
        );
        assert_eq!(
            *Domains::from(D::Pod).union(D::Init).domains(),
            HashSet::from([D::Init, D::Pod])
        );
        assert_eq!(pods().complement().domains().len(), D::iter().count() - 2);
        assert!(!pods().complement().contains(D::Pod));
        assert!(pods().union(Domains::empty()).contains(D::Pod));
        assert!(Domains::all().complement().domains().is_empty());
    }

    #[test]
    fn descriptions_show_how_a_set_was_built() {
        let set = Domains::from(CD::AnyProcessDomain)
            .difference(CD::Pod)
            .difference(D::Init)
            .union(Domains::from(D::Pod).intersection(CD::McsExempt));

        assert_eq!(
            set.to_string(),
            "(any_p - pod_p - init_t) | (pod_t & mcs_exempt_p)"
        );
        assert_eq!(
            Domains::from(D::Init)
                .difference(Domains::from(CD::Host).difference(D::Init))
                .to_string(),
            "init_t - (host_p - init_t)"
        );
    }
}
