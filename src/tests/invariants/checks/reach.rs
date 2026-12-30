// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The invariant that one domain has no path to another.
//!
//! The policy makes a graph: the domains are its nodes, and each [`Relation`]
//! is a kind of edge between them. [`Unreachable`] searches a part of that
//! graph, picking the relations to follow
//! ([`via`](Unreachable::via)) and the domains to leave out
//! ([`avoiding`](Unreachable::avoiding)).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Display,
};

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    classes::permissions::{
        file::FilePermissions as File, process::ProcessPermissions as Process,
        unix_stream_socket::UnixStreamSocketPermissions as UnixStreamSocket,
    },
    domains::domain::Domain,
    tests::{
        engine::{domains::Domains, policy_forms::access_policy::AccessPolicy},
        invariants::{Invariant, violation::Violation},
    },
};

/// A way for one domain to act on another: a kind of edge in the graph.
///
/// Each asks only for the permissions the kernel cannot do without, so an edge
/// may turn out not to be usable, but a usable one is never missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum Relation {
    /// Becomes the other by executing a file: `process transition`, and an
    /// executable the one may execute and the other be entered through.
    Exec,
    /// Becomes the other without executing anything: `process dyntransition`,
    /// and `process setcurrent` on itself.
    SetCon,
    /// Traces the other: `process ptrace`.
    Ptrace,
    /// Writes the code of the other: some type it may write files of, and the
    /// other may run or map as code.
    WriteCode,
    /// Connects to a unix stream socket the other listens on:
    /// `unix_stream_socket connectto`.
    Connect,
}

impl Relation {
    /// The edges of this relation in a policy that gives this `access`.
    fn edges(self, access: &AccessPolicy) -> Vec<Edge> {
        let edge = |from, to, through| Edge {
            from,
            to,
            relation: self,
            through,
        };

        let edges: Vec<Edge> = match self {
            Relation::Exec => {
                let entrypoints = access.pairs(File::Entrypoint);
                access
                    .pairs(Process::Transition)
                    .into_iter()
                    .filter_map(|(from, to)| {
                        entrypoints
                            .iter()
                            .find(|&&(entered, executable)| {
                                entered == to && access.allows(from, executable, File::Execute)
                            })
                            .map(|&(_, executable)| edge(from, to, Some(executable)))
                    })
                    .collect()
            }
            Relation::SetCon => access
                .pairs(Process::DynTransition)
                .into_iter()
                .filter(|&(from, _)| access.allows(from, from, Process::SetCurrent))
                .map(|(from, to)| edge(from, to, None))
                .collect(),
            Relation::Ptrace => access
                .pairs(Process::Ptrace)
                .into_iter()
                .map(|(from, to)| edge(from, to, None))
                .collect(),
            Relation::WriteCode => {
                let mut runners: HashMap<Domain, Vec<Domain>> = HashMap::new();
                let mapped = access
                    .pairs(File::Execute)
                    .into_iter()
                    .filter(|&(to, code)| access.allows(to, code, File::Map));
                for (to, code) in access
                    .pairs(File::Entrypoint)
                    .into_iter()
                    .chain(access.pairs(File::ExecuteNoTrans))
                    .chain(mapped)
                {
                    let runners = runners.entry(code).or_default();
                    if !runners.contains(&to) {
                        runners.push(to);
                    }
                }

                [File::Write, File::Append, File::Create, File::RelabelTo]
                    .into_iter()
                    .flat_map(|permission| access.pairs(permission))
                    .flat_map(|(from, code)| {
                        runners
                            .get(&code)
                            .into_iter()
                            .flatten()
                            .map(move |&to| edge(from, to, Some(code)))
                    })
                    .collect()
            }
            Relation::Connect => access
                .pairs(UnixStreamSocket::ConnectTo)
                .into_iter()
                .map(|(from, to)| edge(from, to, None))
                .collect(),
        };

        // A domain acting on itself gets it nowhere new.
        edges
            .into_iter()
            .filter(|edge| edge.from != edge.to)
            .collect()
    }
}

impl Display for Relation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Relation::Exec => write!(f, "exec"),
            Relation::SetCon => write!(f, "setcon"),
            Relation::Ptrace => write!(f, "ptrace"),
            Relation::WriteCode => write!(f, "write code"),
            Relation::Connect => write!(f, "connect"),
        }
    }
}

/// `from` acting on `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Edge {
    from: Domain,
    to: Domain,
    relation: Relation,
    /// The type of the files `from` acts through, for the relations that go
    /// through files.
    through: Option<Domain>,
}

impl Display for Edge {
    /// The edge as it leaves `from`, such as `-[exec containerd_exec_t]-> pod_t`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.through {
            Some(through) => write!(f, "-[{} {through}]-> {}", self.relation, self.to),
            None => write!(f, "-[{}]-> {}", self.relation, self.to),
        }
    }
}

/// No domain of one set has a path to any domain of another:
///
/// ```ignore
/// Unreachable::between(
///     "system containers never trace their way to what the CRI runs",
///     CD::SystemContainer,
///     CD::CriContainer,
/// )
/// .via([Relation::Ptrace])
/// .avoiding(D::Init)
/// ```
#[derive(Debug, Clone)]
pub(crate) struct Unreachable {
    description: &'static str,
    from: Domains,
    to: Domains,
    /// The relations a path may follow.
    via: Vec<Relation>,
    /// The domains a path may not enter.
    avoiding: Option<Domains>,
}

impl Unreachable {
    /// No path from `from` to `to`, which is to say `description`.
    ///
    /// Follows every [`Relation`] through every domain, until
    /// [`via`](Self::via) and [`avoiding`](Self::avoiding) narrow it down.
    ///
    /// # Panics
    ///
    /// When `from` or `to` is empty, which would hold of any policy, or they
    /// share a domain, which would hold of none.
    pub(crate) fn between(
        description: &'static str,
        from: impl Into<Domains>,
        to: impl Into<Domains>,
    ) -> Unreachable {
        let from = from.into();
        let to = to.into();
        assert!(
            !from.domains().is_empty() && !to.domains().is_empty(),
            "\"no path from {from} to {to}\" says nothing"
        );
        assert!(
            from.domains().is_disjoint(to.domains()),
            "{from} and {to} share domains, which reach themselves"
        );

        Unreachable {
            description,
            from,
            to,
            via: Relation::iter().collect(),
            avoiding: None,
        }
    }

    /// Follow `relations`, and only those.
    ///
    /// # Panics
    ///
    /// When there are none: nothing is reachable then.
    pub(crate) fn via(mut self, relations: impl IntoIterator<Item = Relation>) -> Unreachable {
        self.via = relations.into_iter().collect();
        assert!(!self.via.is_empty(), "\"{self}\" follows no relations");
        self
    }

    /// Leave `trusted` out of the graph: a path through one of them doesn't
    /// count, because it is trusted not to be used that way.
    ///
    /// # Panics
    ///
    /// When it leaves out a domain the paths start from or lead to, which
    /// would quietly narrow what the invariant says.
    pub(crate) fn avoiding(mut self, trusted: impl Into<Domains>) -> Unreachable {
        let trusted = trusted.into();
        assert!(
            trusted.domains().is_disjoint(self.from.domains())
                && trusted.domains().is_disjoint(self.to.domains()),
            "\"{self}\" cannot avoid its own ends, {trusted}"
        );
        self.avoiding = Some(trusted);
        self
    }

    /// The edges a path may follow, by the domain they leave from.
    fn graph(&self, policy: &AccessPolicy) -> HashMap<Domain, Vec<Edge>> {
        let avoided = |domain| {
            self.avoiding
                .as_ref()
                .is_some_and(|avoiding| avoiding.contains(domain))
        };

        let mut graph: HashMap<Domain, Vec<Edge>> = HashMap::new();
        for edge in self
            .via
            .iter()
            .flat_map(|relation| relation.edges(policy))
            .filter(|edge| !avoided(edge.to))
        {
            graph.entry(edge.from).or_default().push(edge);
        }
        graph
    }
}

impl Invariant for Unreachable {
    fn description(&self) -> &'static str {
        self.description
    }

    /// Violated by each domain of `to` that can be reached, for which it gives
    /// one of the shortest paths there.
    fn check(&self, policy: &AccessPolicy) -> Result<(), Vec<Violation>> {
        /// The domains `keep` says to keep, in declaration order.
        fn domains_where(keep: impl Fn(Domain) -> bool) -> Vec<Domain> {
            Domain::iter().filter(|&domain| keep(domain)).collect()
        }

        let graph = self.graph(policy);

        // Breadth first, from every start at once, so the first edge into a
        // domain is on a shortest path to it.
        let starts = domains_where(|domain| self.from.contains(domain));
        let mut seen: HashSet<Domain> = starts.iter().copied().collect();
        let mut queue: VecDeque<Domain> = starts.into();
        let mut reached_by: HashMap<Domain, Edge> = HashMap::new();
        while let Some(domain) = queue.pop_front() {
            for &edge in graph.get(&domain).into_iter().flatten() {
                if seen.insert(edge.to) {
                    reached_by.insert(edge.to, edge);
                    queue.push_back(edge.to);
                }
            }
        }

        let paths = domains_where(|domain| self.to.contains(domain) && seen.contains(&domain))
            .into_iter()
            .map(|reached| {
                let mut edges = vec![];
                let mut from = reached;
                while let Some(&edge) = reached_by.get(&from) {
                    edges.push(edge);
                    from = edge.from;
                }
                edges.reverse();
                Violation::Path { from, edges }
            })
            .collect();
        Violation::outcome(paths)
    }
}

impl Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let via: Vec<String> = self.via.iter().map(Relation::to_string).collect();
        write!(
            f,
            "no path from {} to {} via {}",
            self.from,
            self.to,
            via.join(", ")
        )?;
        if let Some(avoiding) = &self.avoiding {
            write!(f, ", avoiding {avoiding}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cil::Target,
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
        entities::statement::{EntityStatement as ES, ExecInto},
        tests::engine::policy_forms::access_policy::tests::access,
    };

    /// What `unreachable` finds in a policy of `rules`, in words.
    fn violations(unreachable: Unreachable, rules: impl IntoIterator<Item = ES>) -> Vec<String> {
        let found = unreachable.check(&access(rules)).err().unwrap_or_default();
        found.iter().map(Violation::to_string).collect()
    }

    /// The edges of `relation` in a policy of `rules`, as (from, to).
    fn edges(relation: Relation, rules: impl IntoIterator<Item = ES>) -> Vec<(Domain, Domain)> {
        relation
            .edges(&access(rules))
            .into_iter()
            .map(|edge| (edge.from, edge.to))
            .collect()
    }

    /// pod_t traces the kubelet, which connects to machined.
    fn two_steps() -> [ES; 2] {
        [
            ES::allow(D::Pod, D::Kubelet, [Process::Ptrace]),
            ES::allow(D::Kubelet, D::Init, [UnixStreamSocket::ConnectTo]),
        ]
    }

    #[test]
    fn finds_paths_of_several_steps() {
        assert_eq!(
            violations(
                // Every relation is followed unless told otherwise.
                Unreachable::between("test", CD::Pod, D::Init),
                two_steps()
            ),
            ["pod_t -[ptrace]-> kubelet_t -[connect]-> init_t"]
        );
    }

    #[test]
    fn follows_only_the_relations_given() {
        assert!(
            violations(
                Unreachable::between("test", CD::Pod, D::Init).via([Relation::Ptrace]),
                two_steps()
            )
            .is_empty()
        );
    }

    #[test]
    fn stays_out_of_avoided_domains() {
        assert!(
            violations(
                Unreachable::between("test", CD::Pod, D::Init)
                    .via(Relation::iter())
                    .avoiding(D::Kubelet),
                two_steps()
            )
            .is_empty()
        );
    }

    #[test]
    fn edges_have_a_direction() {
        assert!(
            violations(
                Unreachable::between("test", D::Init, CD::Pod).via(Relation::iter()),
                two_steps()
            )
            .is_empty()
        );
    }

    #[test]
    fn shows_the_shortest_path() {
        let shortcut = ES::allow(D::Pod, D::Init, [Process::Ptrace]);
        assert_eq!(
            violations(
                Unreachable::between("test", CD::Pod, D::Init).via(Relation::iter()),
                two_steps().into_iter().chain([shortcut])
            ),
            ["pod_t -[ptrace]-> init_t"]
        );
    }

    #[test]
    fn exec_takes_a_shared_executable() {
        let transition = ES::allow(D::Init, D::Udev, [Process::Transition]);
        assert!(edges(Relation::Exec, [transition]).is_empty());

        let exec = ES::exec(D::Init, D::UdevExec, ExecInto::Requested(D::Udev));
        assert_eq!(edges(Relation::Exec, exec), [(D::Init, D::Udev)]);
    }

    #[test]
    fn setcon_takes_setcurrent() {
        let transition = ES::allow(D::Init, D::Udev, [Process::DynTransition]);
        assert!(edges(Relation::SetCon, [transition.clone()]).is_empty());

        let set_current = ES::allow(D::Init, Target::SelfDomain, [Process::SetCurrent]);
        assert_eq!(
            edges(Relation::SetCon, [transition, set_current]),
            [(D::Init, D::Udev)]
        );
    }

    #[test]
    fn write_code_joins_writers_to_runners() {
        let write = ES::allow(D::Pod, D::CniPlugin, [File::Append]);
        // Reading what another wrote is not running it.
        let read = ES::allow(D::Init, D::CniPlugin, [File::Read, File::Map]);
        assert!(edges(Relation::WriteCode, [write.clone(), read]).is_empty());

        for run in [
            vec![File::Entrypoint],
            vec![File::ExecuteNoTrans],
            vec![File::Execute, File::Map],
        ] {
            assert_eq!(
                edges(
                    Relation::WriteCode,
                    [write.clone(), ES::allow(D::Init, D::CniPlugin, run)]
                ),
                [(D::Pod, D::Init)]
            );
        }
    }

    #[test]
    #[should_panic(expected = "share domains")]
    fn overlapping_ends_panic() {
        Unreachable::between("test", CD::Pod, CD::Container);
    }

    #[test]
    #[should_panic(expected = "cannot avoid its own ends")]
    fn avoiding_an_end_panics() {
        Unreachable::between("test", CD::Pod, CD::Host).avoiding(D::Init);
    }
}
