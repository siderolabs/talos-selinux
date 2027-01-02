// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! A policy as who may do what to whom.

use std::{
    collections::{BTreeMap, HashSet},
    fmt::Display,
    rc::Rc,
};

use crate::{
    cil::{CILStatement, Target},
    classes::Permission,
    domains::domain::Domain,
    tests::engine::domains::Domains,
};

use super::resolved_policy::ResolvedPolicy;

/// Every domain of one set having a permission on every domain of another.
#[derive(Debug, Clone)]
pub(crate) struct AllowStatement {
    source: &'static Domains,
    target: &'static Domains,
    permission: Permission,
    /// The rule this comes from, shared with the others that do.
    origin: Rc<CILStatement>,
}

impl AllowStatement {
    /// Whether this lets `source` do something to `target`.
    fn covers(&self, source: Domain, target: Domain) -> bool {
        self.source.contains(source) && self.target.contains(target)
    }

    /// The rule this comes from.
    pub(crate) fn origin(&self) -> &CILStatement {
        &self.origin
    }
}

impl Display for AllowStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "allow {} on {}: {} {}",
            self.source,
            self.target,
            self.permission.class(),
            self.permission
        )
    }
}

/// The allow rules of a [`ResolvedPolicy`], between sets of domains.
///
/// A rule on `self` is a statement for each of its sources, on itself.
///
/// The sets are only expanded to pairs of domains for the permissions asked
/// about: doing so for every rule is far more work than any check.
#[derive(Debug, Clone)]
pub(crate) struct AccessPolicy {
    /// The statements, by the permission they grant.
    statements: BTreeMap<Permission, Vec<AllowStatement>>,
}

impl AccessPolicy {
    /// The statements granting `permission`.
    pub(crate) fn granting(&self, permission: impl Into<Permission>) -> &[AllowStatement] {
        self.statements
            .get(&permission.into())
            .map_or(&[], Vec::as_slice)
    }

    /// Every source that has `permission`, and the target it has it on, in the
    /// order the domains are declared.
    pub(crate) fn pairs(&self, permission: impl Into<Permission>) -> Vec<(Domain, Domain)> {
        let pairs: HashSet<(Domain, Domain)> =
            self.granting(permission)
                .iter()
                .flat_map(|statement| {
                    let targets = statement.target.domains();
                    statement.source.domains().iter().flat_map(move |&source| {
                        targets.iter().map(move |&target| (source, target))
                    })
                })
                .collect();

        let mut pairs: Vec<(Domain, Domain)> = pairs.into_iter().collect();
        pairs.sort_by_key(|&(source, target)| (source as usize, target as usize));
        pairs
    }

    /// A statement granting `source` `permission` on `target`, if there is
    /// one.
    pub(crate) fn statement(
        &self,
        source: Domain,
        target: Domain,
        permission: impl Into<Permission>,
    ) -> Option<&AllowStatement> {
        self.granting(permission)
            .iter()
            .find(|statement| statement.covers(source, target))
    }

    /// Whether `source` has `permission` on `target`.
    pub(crate) fn allows(
        &self,
        source: Domain,
        target: Domain,
        permission: impl Into<Permission>,
    ) -> bool {
        self.statement(source, target, permission).is_some()
    }
}

impl From<&ResolvedPolicy> for AccessPolicy {
    fn from(policy: &ResolvedPolicy) -> AccessPolicy {
        let mut statements: BTreeMap<Permission, Vec<AllowStatement>> = BTreeMap::new();
        for origin in policy.statements() {
            let CILStatement::Allow {
                source,
                target,
                permissions,
                ..
            } = origin
            else {
                continue;
            };

            let source: &'static Domains = (*source).into();
            let between: Vec<(&'static Domains, &'static Domains)> = match *target {
                Target::Domain(target) => vec![(source, target.into())],
                Target::CompositeDomain(target) => vec![(source, target.into())],
                // Not the set on itself: that would let each of the sources
                // act on the others.
                Target::SelfDomain => source
                    .domains()
                    .iter()
                    .map(|&domain| (domain.into(), domain.into()))
                    .collect(),
            };

            let origin = Rc::new(origin.clone());
            for &permission in permissions {
                statements
                    .entry(permission)
                    .or_default()
                    .extend(between.iter().map(|&(source, target)| AllowStatement {
                        source,
                        target,
                        permission,
                        origin: Rc::clone(&origin),
                    }));
            }
        }

        AccessPolicy { statements }
    }
}

impl Display for AccessPolicy {
    /// The statements, one to a line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for statement in self.statements.values().flatten() {
            writeln!(f, "{statement}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        cil::CompileCILRules,
        classes::permissions::process::ProcessPermissions as Process,
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
        entities::statement::EntityStatement as ES,
        tests::engine::{
            booleans::PolicyBooleanState, policy_forms::abstract_policy::AbstractPolicy,
        },
    };

    /// The access `rules` give: a small policy to test with.
    pub(crate) fn access(rules: impl IntoIterator<Item = ES>) -> AccessPolicy {
        let statements = rules.into_iter().flat_map(|rule| rule.rules());
        AccessPolicy::from(&AbstractPolicy::new(statements).resolve(&PolicyBooleanState::default()))
    }

    #[test]
    fn composites_stand_for_their_members() {
        let access = access([ES::allow(CD::Pod, CD::Pod, [Process::Ptrace])]);

        assert_eq!(
            access.pairs(Process::Ptrace),
            [
                (D::Pod, D::Pod),
                (D::Pod, D::PodPrivileged),
                (D::PodPrivileged, D::Pod),
                (D::PodPrivileged, D::PodPrivileged),
            ]
        );
        assert!(!access.allows(D::Pod, D::Init, Process::Ptrace));
        assert!(!access.allows(D::Pod, D::Pod, Process::Fork));
    }

    #[test]
    fn self_is_each_source_on_itself() {
        let access = access([ES::allow(CD::Pod, Target::SelfDomain, [Process::Ptrace])]);

        assert_eq!(
            access.pairs(Process::Ptrace),
            [(D::Pod, D::Pod), (D::PodPrivileged, D::PodPrivileged)]
        );
    }

    #[test]
    fn statements_keep_the_rule_they_come_from() {
        let access = access([ES::allow(CD::Pod, Target::SelfDomain, [Process::Ptrace])]);
        let statement = access.statement(D::Pod, D::Pod, Process::Ptrace).unwrap();

        assert_eq!(
            statement.to_string(),
            "allow pod_t on pod_t: process ptrace"
        );
        assert_eq!(
            statement.origin().to_string(),
            "(allow pod_p self (process (ptrace)))"
        );
    }
}
