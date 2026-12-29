// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! A policy as who may do what to whom.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Display,
};

use crate::{
    cil::{CILStatement, Source, Target},
    classes::Permission,
    domains::{composites::CompositeDomain, domain::Domain},
    tests::engine::domains::Domains,
};

use super::resolved_policy::ResolvedPolicy;

/// Every domain of one set having a permission on every domain of another.
#[derive(Debug, Clone)]
pub(crate) struct AllowStatement {
    source: Domains,
    target: Domains,
    permission: Permission,
    /// The rule this comes from.
    origin: CILStatement,
}

impl AllowStatement {
    /// Whether this lets `source` do something to `target`.
    fn covers(&self, source: Domain, target: Domain) -> bool {
        self.source.contains(source) && self.target.contains(target)
    }

    /// The rule this comes from, as the policy words it.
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
/// - A composite domain is the set of the domains that the policy's own
///   `typeattributeset` statements put in it, not of those its definition
///   lists.
/// - A rule on `self` is a statement for each of its sources, on itself.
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
        let mut members: HashMap<CompositeDomain, HashSet<Domain>> = HashMap::new();
        for statement in policy.statements() {
            if let CILStatement::TypeAttributeSet { attribute, domains } = statement {
                members.entry(*attribute).or_default().extend(domains);
            }
        }
        let composite = |composite: CompositeDomain| {
            let members = members.get(&composite).cloned().unwrap_or_default();
            Domains::named(members, composite.to_string())
        };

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

            let source = match *source {
                Source::Domain(domain) => domain.into(),
                Source::CompositeDomain(source) => composite(source),
            };
            let between: Vec<(Domains, Domains)> = match *target {
                Target::Domain(domain) => vec![(source, domain.into())],
                Target::CompositeDomain(target) => vec![(source, composite(target))],
                // Not the set on itself: that would let each of the sources
                // act on the others.
                Target::SelfDomain => source
                    .domains()
                    .iter()
                    .map(|&domain| (domain.into(), domain.into()))
                    .collect(),
            };

            for &permission in permissions {
                statements
                    .entry(permission)
                    .or_default()
                    .extend(between.iter().map(|(source, target)| AllowStatement {
                        source: source.clone(),
                        target: target.clone(),
                        permission,
                        origin: origin.clone(),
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

    /// The access `rules` give, with pod_p holding `pods`: a small policy to
    /// test with.
    fn access_with_pods(
        rules: impl IntoIterator<Item = ES>,
        pods: impl IntoIterator<Item = Domain>,
    ) -> AccessPolicy {
        let statements = rules.into_iter().flat_map(|rule| rule.rules()).chain([
            CILStatement::TypeAttributeSet {
                attribute: CD::Pod,
                domains: pods.into_iter().collect(),
            },
        ]);
        AccessPolicy::from(&AbstractPolicy::new(statements).resolve(&PolicyBooleanState::default()))
    }

    /// The access `rules` give, with pod_p as defined and every other
    /// composite empty: a small policy to test with.
    pub(crate) fn access(rules: impl IntoIterator<Item = ES>) -> AccessPolicy {
        access_with_pods(rules, [D::Pod, D::PodPrivileged])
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

    /// Members come from the policy, even where that is not what the
    /// composite's definition says.
    #[test]
    fn members_are_the_ones_the_policy_lists() {
        let access = access_with_pods(
            [ES::allow(CD::Pod, D::Init, [Process::Ptrace])],
            [D::Pod, D::Etcd],
        );

        assert_eq!(
            access.pairs(Process::Ptrace),
            [(D::Etcd, D::Init), (D::Pod, D::Init)]
        );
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
