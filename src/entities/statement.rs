// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The statements an entity may contribute to the policy.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{
        ObjectClass, Permission, PermissionSet,
        composites::CompositePermission,
        permissions::{
            blk_file::BlkFilePermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
            fifo_file::FifoFilePermissions, file::FilePermissions,
            icmp_socket::IcmpSocketPermissions, lnk_file::LnkFilePermissions,
            process::ProcessPermissions, rawip_socket::RawipSocketPermissions,
            sctp_socket::SctpSocketPermissions, sock_file::SockFilePermissions,
            tcp_socket::TcpSocketPermissions, udp_socket::UdpSocketPermissions,
            unix_dgram_socket::UnixDgramSocketPermissions,
            unix_stream_socket::UnixStreamSocketPermissions,
        },
    },
    domains::domain::Domain,
    object::PolicyObject,
};

/// Enumeration of possible target domains for a process exec transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecInto {
    /// The domain of the process that ran it: no transition.
    Own,
    /// Another domain, picked by a type transition. There is one per source
    /// and executable, so every exec of it by that source lands there.
    Auto(Domain),
    /// Another domain, which the source asks for with `setexeccon`. For when
    /// several domains are entered through one executable, or the source also
    /// runs it in [`Own`](ExecInto::Own), which a type transition would rule
    /// out.
    Requested(Domain),
}

/// Enumeration of possible types for an object created in a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(unused)]
pub(crate) enum CreateAs {
    /// The type of the parent directory, by inheritance: no transition.
    Parent,
    /// Another type, picked by a type transition. There is one per creator,
    /// parent and class, so everything of that class the creator makes in
    /// that parent gets it.
    Auto(Domain),
    /// Another type, which the creator asks for with `setfscreatecon`. For
    /// when one creator makes several types in the same parent, or also
    /// makes [`Parent`](CreateAs::Parent) typed objects there, which a type
    /// transition would rule out.
    Requested(Domain),
}

/// A statement an entity contributes to the policy. Intentionally a subset of CIL.
///
/// Every one of these may also appear inside a `booleanif`, so there is none
/// for conditionals themselves: those are a
/// [`Conditional`](super::conditional::Conditional).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(unused)]
pub(crate) enum EntityStatement {
    /// Grants `source` the `permissions` of `class` on objects of `target`.
    Allow {
        source: Source,
        target: Target,
        class: ObjectClass,
        /// Permissions of `class`.
        permissions: BTreeSet<Permission>,
    },
    /// Labels objects of `class` that `source` creates from objects of `target`
    /// with the type of `result`.
    TypeTransition {
        source: Domain,
        target: Domain,
        class: ObjectClass,
        result: Domain,
    },
}

impl EntityStatement {
    /// An allow rule granting `source` `permissions` on objects of `target`, in
    /// the permissions' own class.
    ///
    /// # Panics
    ///
    /// When `permissions` is empty: an allow rule has to grant something.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> EntityStatement {
        let source = source.into();
        let target = target.into();
        let permissions: BTreeSet<Permission> = permissions.into_iter().map(Into::into).collect();
        assert!(
            !permissions.is_empty(),
            "allow {source} {target} ({}) grants no permissions",
            P::CLASS
        );

        EntityStatement::Allow {
            source,
            target,
            class: P::CLASS,
            permissions,
        }
    }

    /// The allow rules granting `source` the permissions of `composite` on
    /// objects of `target`: one rule for each class the composite spans, in
    /// the order the classes are defined.
    #[allow(unused)]
    pub(crate) fn allow_composite(
        source: impl Into<Source>,
        target: impl Into<Target>,
        composite: CompositePermission,
    ) -> Vec<EntityStatement> {
        let source = source.into();
        let target = target.into();

        let mut by_class: BTreeMap<ObjectClass, BTreeSet<Permission>> = BTreeMap::new();
        for permission in composite.definition().permissions() {
            by_class
                .entry(permission.class())
                .or_default()
                .insert(*permission);
        }

        by_class
            .into_iter()
            .map(|(class, permissions)| EntityStatement::Allow {
                source,
                target,
                class,
                permissions,
            })
            .collect()
    }

    /// A rule to tell linux what the labels of new objects/processes should be.
    /// This is done by telling that labels objects of `class` that `source`
    /// creates from objects of `target` with the type of `result`.
    ///
    /// For the `process` class, `target` is the executable and `result` the
    /// domain the new process runs in. For the file classes, `target` is the
    /// parent directory.
    ///
    /// This only picks the label: the access itself still has to be allowed
    /// with a separate allow rule.
    pub(crate) fn type_transition(
        source: Domain,
        target: Domain,
        class: ObjectClass,
        result: Domain,
    ) -> EntityStatement {
        EntityStatement::TypeTransition {
            source,
            target,
            class,
            result,
        }
    }

    /// The rules that let `source` execute files of `executable`, with the
    /// resulting process running in the domain `into` names.
    ///
    /// Whichever domain the process ends up in, the kernel opens `executable`
    /// as `source` before the domain changes, so `source` always gets
    /// `file (getattr open read execute)` on it. On top of that:
    ///
    /// - [`Own`](ExecInto::Own): `source` runs it in place and maps it
    ///   (`file (execute_no_trans map)`).
    /// - [`Auto(d)`](ExecInto::Auto): `source` may move to `d`
    ///   (`process transition`), `d` may be entered through `executable` and
    ///   map it (`file (entrypoint execute map read)`), and a type transition
    ///   picks `d`.
    /// - [`Requested(d)`](ExecInto::Requested): the same as `Auto(d)`, but in
    ///   place of the type transition, `source` gets `process setexec` on
    ///   itself, to ask for `d` with `setexeccon`.
    ///
    /// # Panics
    ///
    /// When `into` names `source` itself: that is no transition, and is
    /// [`ExecInto::Own`] instead.
    pub(crate) fn exec(source: Domain, executable: Domain, into: ExecInto) -> Vec<EntityStatement> {
        let opened = [
            FilePermissions::Execute,
            FilePermissions::GetAttr,
            FilePermissions::Open,
            FilePermissions::Read,
        ];
        let transition = |domain: Domain| {
            assert!(
                source != domain,
                "exec of {executable} by {source} stays in {source}: that is ExecInto::Own"
            );
            vec![
                // Source needs to be able to read/call execve/open read the executable in executable.
                EntityStatement::allow(source, executable, opened),
                // Source needs to be able to transition a process into domain
                EntityStatement::allow(source, domain, [ProcessPermissions::Transition]),
                // The final domain needs to be able to exec the source file from executable.
                EntityStatement::allow(
                    domain,
                    executable,
                    [
                        FilePermissions::Entrypoint,
                        FilePermissions::Execute,
                        FilePermissions::Map,
                        FilePermissions::Read,
                    ],
                ),
            ]
        };

        match into {
            ExecInto::Own => vec![EntityStatement::allow(
                source,
                executable,
                opened
                    .into_iter()
                    .chain([FilePermissions::ExecuteNoTrans, FilePermissions::Map]),
            )],
            ExecInto::Auto(domain) => {
                let mut statements = transition(domain);
                // If auto, we are telling the kernel to perform this relabeling, and not force the process
                // to set labels for us.
                statements.push(EntityStatement::type_transition(
                    source,
                    executable,
                    ObjectClass::Process,
                    domain,
                ));
                statements
            }
            ExecInto::Requested(domain) => {
                let mut statements = transition(domain);
                statements.push(EntityStatement::allow(
                    source,
                    Target::SelfDomain,
                    [ProcessPermissions::SetExec],
                ));
                statements
            }
        }
    }

    /// The rules that let `creator` create objects of `classes` in
    /// directories of `parent`, with the type `created` names.
    ///
    /// Whatever type the objects end up with, `creator` adds their entries to
    /// `parent` (`dir (search write add_name)`), and creates them as that type
    /// (`create` in each of `classes`). On top of that:
    ///
    /// - [`Parent`](CreateAs::Parent): nothing; the objects inherit `parent`'s
    ///   type.
    /// - [`Auto(t)`](CreateAs::Auto): a type transition picks `t`, one for
    ///   each of `classes`.
    /// - [`Requested(t)`](CreateAs::Requested): `creator` gets
    ///   `process setfscreate` on itself, to ask for `t` with
    ///   `setfscreatecon`.
    ///
    /// Whatever else `creator` does with the objects once created (write,
    /// rename, unlink, ...) is still granted separately.
    ///
    /// # Panics
    ///
    /// When `classes` is empty or holds a class other than `file`, `dir`,
    /// `lnk_file`, `chr_file`, `blk_file`, `sock_file`, or `fifo_file`, or
    /// when `created` names `parent` itself: that is no transition, and is
    /// [`CreateAs::Parent`] instead.
    pub(crate) fn create(
        creator: Domain,
        parent: Domain,
        classes: impl IntoIterator<Item = ObjectClass>,
        created: CreateAs,
    ) -> Vec<EntityStatement> {
        let classes: BTreeSet<ObjectClass> = classes.into_iter().collect();
        assert!(!classes.is_empty(), "{creator} creates nothing in {parent}");
        let creates: BTreeMap<ObjectClass, Permission> = classes
            .iter()
            .map(|&class| match create_permission(class) {
                Some(create) => (class, create),
                None => panic!(
                    "{creator} creates {class} in {parent}: {class} is not created in a directory"
                ),
            })
            .collect();
        let result = match created {
            CreateAs::Parent => parent,
            CreateAs::Auto(result) | CreateAs::Requested(result) => {
                assert!(
                    parent != result,
                    "{creator} creating {result} in {parent} inherits it: that is CreateAs::Parent"
                );
                result
            }
        };

        let mut statements = vec![EntityStatement::allow(
            creator,
            parent,
            [
                DirPermissions::Search,
                DirPermissions::Write,
                DirPermissions::AddName,
            ],
        )];
        statements.extend(
            creates
                .iter()
                .map(|(&class, &create)| EntityStatement::Allow {
                    source: creator.into(),
                    target: result.into(),
                    class,
                    permissions: BTreeSet::from([create]),
                }),
        );

        match created {
            CreateAs::Parent => {}
            CreateAs::Auto(result) => statements.extend(
                creates
                    .keys()
                    .map(|&class| EntityStatement::type_transition(creator, parent, class, result)),
            ),
            CreateAs::Requested(_) => statements.push(EntityStatement::allow(
                creator,
                Target::SelfDomain,
                [ProcessPermissions::SetFsCreate],
            )),
        }

        statements
    }

    /// The rules that let `relabeler` change the type of filesystem objects
    /// (`file`, `dir`, `lnk_file`, `chr_file`, `blk_file`, `sock_file` and
    /// `fifo_file`) from `from` to `to`.
    ///
    /// The kernel checks a relabel twice, with `relabeler` as the source both
    /// times: `relabelfrom` against the object's current type, and
    /// `relabelto` against its new one. The two have different targets, so
    /// this is two allow rules for each class.
    ///
    /// The kernel also checks `filesystem associate` with the new type as the
    /// source and the filesystem's type as the target. This does not grant
    /// that: it belongs to the type, not to `relabeler`.
    ///
    /// Whatever `relabeler` needs to reach the objects (`getattr` on them,
    /// `search` on the directories above them) is still granted separately.
    ///
    /// # Panics
    ///
    /// When `from` and `to` are the same: that changes nothing.
    pub(crate) fn relabel(
        relabeler: Domain,
        from: impl Into<Target>,
        to: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let from = from.into();
        let to = to.into();
        assert!(from != to, "{relabeler} relabels {from} to itself");

        let classes: [(ObjectClass, Permission, Permission); 7] = [
            (
                ObjectClass::File,
                FilePermissions::RelabelFrom.into(),
                FilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::Dir,
                DirPermissions::RelabelFrom.into(),
                DirPermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::LnkFile,
                LnkFilePermissions::RelabelFrom.into(),
                LnkFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::ChrFile,
                ChrFilePermissions::RelabelFrom.into(),
                ChrFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::BlkFile,
                BlkFilePermissions::RelabelFrom.into(),
                BlkFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::SockFile,
                SockFilePermissions::RelabelFrom.into(),
                SockFilePermissions::RelabelTo.into(),
            ),
            (
                ObjectClass::FifoFile,
                FifoFilePermissions::RelabelFrom.into(),
                FifoFilePermissions::RelabelTo.into(),
            ),
        ];

        classes
            .into_iter()
            .flat_map(|(class, relabel_from, relabel_to)| {
                [
                    EntityStatement::Allow {
                        source: relabeler.into(),
                        target: from,
                        class,
                        permissions: BTreeSet::from([relabel_from]),
                    },
                    EntityStatement::Allow {
                        source: relabeler.into(),
                        target: to,
                        class,
                        permissions: BTreeSet::from([relabel_to]),
                    },
                ]
            })
            .collect()
    }

    /// The rules that let `client` connect to a unix stream socket that
    /// `server` listens on, through a socket file of `socket_file`.
    ///
    /// The client's end is its own, so using it is checked against `self`.
    /// To connect it, the kernel checks `sock_file write` on the socket file,
    /// then `unix_stream_socket connectto` on the listening process's domain.
    /// The client also gets `sock_file getattr`, to stat the socket before it
    /// connects.
    ///
    /// Reaching the socket file (`search` on the directories above it) is
    /// still granted separately.
    pub(crate) fn open_unix_socket(
        client: impl Into<Source>,
        server: impl Into<Target>,
        socket_file: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let client = client.into();
        vec![
            EntityStatement::allow(
                client,
                Target::SelfDomain,
                [
                    UnixStreamSocketPermissions::Connect,
                    UnixStreamSocketPermissions::Create,
                    UnixStreamSocketPermissions::GetAttr,
                    UnixStreamSocketPermissions::GetOpt,
                    UnixStreamSocketPermissions::Ioctl,
                    UnixStreamSocketPermissions::Read,
                    UnixStreamSocketPermissions::SetOpt,
                    UnixStreamSocketPermissions::Shutdown,
                    UnixStreamSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(
                client,
                socket_file,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            EntityStatement::allow(client, server, [UnixStreamSocketPermissions::ConnectTo]),
        ]
    }

    /// The rules that let `server` listen on a unix stream socket, through a
    /// socket file of `socket_file`, and serve the connections to it.
    ///
    /// The listening socket and the connections it accepts are `server`'s
    /// own, so using them is checked against `self`. Binding creates the
    /// socket file. The server also gets to set its mode and owner, and to
    /// remove it, as servers do with one left from an earlier run.
    ///
    /// The directory it is in, and the type transition when `socket_file` is
    /// not that directory's type, are [`create`](EntityStatement::create)'s.
    ///
    /// This lets no one connect, not even `server` itself: that is
    /// [`open_unix_socket`](EntityStatement::open_unix_socket).
    pub(crate) fn open_unix_listener(
        server: impl Into<Source>,
        socket_file: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let server = server.into();
        vec![
            EntityStatement::allow(
                server,
                Target::SelfDomain,
                [
                    UnixStreamSocketPermissions::Accept,
                    UnixStreamSocketPermissions::Bind,
                    UnixStreamSocketPermissions::Create,
                    UnixStreamSocketPermissions::GetAttr,
                    UnixStreamSocketPermissions::GetOpt,
                    UnixStreamSocketPermissions::Ioctl,
                    UnixStreamSocketPermissions::Listen,
                    UnixStreamSocketPermissions::Read,
                    UnixStreamSocketPermissions::SetOpt,
                    UnixStreamSocketPermissions::Shutdown,
                    UnixStreamSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(
                server,
                socket_file,
                [
                    SockFilePermissions::Create,
                    SockFilePermissions::GetAttr,
                    SockFilePermissions::SetAttr,
                    SockFilePermissions::Unlink,
                ],
            ),
        ]
    }

    /// The rules that let `sender` send datagrams to a unix socket that
    /// `receiver` has bound, through a socket file of `socket_file`.
    ///
    /// The sender's end is its own, so using it is checked against `self`.
    /// Whether it connects first or names the socket with each datagram, the
    /// kernel checks `sock_file write` on the socket file, then
    /// `unix_dgram_socket sendto` on the receiving process's domain. The
    /// sender also gets `sock_file getattr`, to stat the socket first.
    ///
    /// This goes one way. For `receiver` to reply, it needs the same rules
    /// towards `sender`, which has to bind a socket file of its own.
    ///
    /// Reaching the socket file (`search` on the directories above it) is
    /// still granted separately.
    pub(crate) fn open_unix_dgram_socket(
        sender: impl Into<Source>,
        receiver: impl Into<Target>,
        socket_file: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let sender = sender.into();
        vec![
            EntityStatement::allow(
                sender,
                Target::SelfDomain,
                [
                    UnixDgramSocketPermissions::Connect,
                    UnixDgramSocketPermissions::Create,
                    UnixDgramSocketPermissions::GetAttr,
                    UnixDgramSocketPermissions::GetOpt,
                    UnixDgramSocketPermissions::Ioctl,
                    UnixDgramSocketPermissions::SetOpt,
                    UnixDgramSocketPermissions::Shutdown,
                    UnixDgramSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(
                sender,
                socket_file,
                [SockFilePermissions::GetAttr, SockFilePermissions::Write],
            ),
            EntityStatement::allow(sender, receiver, [UnixDgramSocketPermissions::SendTo]),
        ]
    }

    /// The rules that let `receiver` bind a unix datagram socket, through a
    /// socket file of `socket_file`, and receive what is sent to it.
    ///
    /// The socket is `receiver`'s own, so using it is checked against `self`.
    /// Datagram sockets have no connections, so there is no `listen` or
    /// `accept`. Binding creates the socket file. The receiver also gets to
    /// set its mode and owner, and to remove it, as servers do with one left
    /// from an earlier run.
    ///
    /// The directory it is in, and the type transition when `socket_file` is
    /// not that directory's type, are [`create`](EntityStatement::create)'s.
    ///
    /// This lets no one send to it: that is
    /// [`open_unix_dgram_socket`](EntityStatement::open_unix_dgram_socket).
    pub(crate) fn open_unix_dgram_listener(
        receiver: impl Into<Source>,
        socket_file: impl Into<Target>,
    ) -> Vec<EntityStatement> {
        let receiver = receiver.into();
        vec![
            EntityStatement::allow(
                receiver,
                Target::SelfDomain,
                [
                    UnixDgramSocketPermissions::Bind,
                    UnixDgramSocketPermissions::Create,
                    UnixDgramSocketPermissions::GetAttr,
                    UnixDgramSocketPermissions::GetOpt,
                    UnixDgramSocketPermissions::Ioctl,
                    UnixDgramSocketPermissions::Read,
                    UnixDgramSocketPermissions::SetOpt,
                    UnixDgramSocketPermissions::Shutdown,
                ],
            ),
            EntityStatement::allow(
                receiver,
                socket_file,
                [
                    SockFilePermissions::Create,
                    SockFilePermissions::GetAttr,
                    SockFilePermissions::SetAttr,
                    SockFilePermissions::Unlink,
                ],
            ),
        ]
    }

    /// The rules that let `source` open TCP connections, to any port of any
    /// host.
    ///
    /// The socket is `source`'s own, so using it is checked against `self`.
    /// Connecting it is also checked against the type of the remote port
    /// (`name_connect`), which is `port_t` for all of them.
    ///
    /// Looking up the host's name first takes
    /// [`open_udp_socket`](EntityStatement::open_udp_socket).
    pub(crate) fn open_tcp_socket(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    TcpSocketPermissions::Connect,
                    TcpSocketPermissions::Create,
                    TcpSocketPermissions::GetAttr,
                    TcpSocketPermissions::GetOpt,
                    TcpSocketPermissions::Ioctl,
                    TcpSocketPermissions::Read,
                    TcpSocketPermissions::SetOpt,
                    TcpSocketPermissions::Shutdown,
                    TcpSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(source, Domain::Port, [TcpSocketPermissions::NameConnect]),
        ]
    }

    /// The rules that let `source` listen for TCP connections, on any port
    /// and address, and serve them.
    ///
    /// The listening socket and the connections it accepts are `source`'s
    /// own, so using them is checked against `self`. Binding is also checked
    /// against the type of the port (`name_bind`) and of the address
    /// (`node_bind`), which are `port_t` and `node_t` for all of them.
    ///
    /// This does not let `source` connect out: that is
    /// [`open_tcp_socket`](EntityStatement::open_tcp_socket).
    pub(crate) fn open_tcp_listener(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    TcpSocketPermissions::Accept,
                    TcpSocketPermissions::Bind,
                    TcpSocketPermissions::Create,
                    TcpSocketPermissions::GetAttr,
                    TcpSocketPermissions::GetOpt,
                    TcpSocketPermissions::Ioctl,
                    TcpSocketPermissions::Listen,
                    TcpSocketPermissions::Read,
                    TcpSocketPermissions::SetOpt,
                    TcpSocketPermissions::Shutdown,
                    TcpSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(source, Domain::Port, [TcpSocketPermissions::NameBind]),
            EntityStatement::allow(source, Domain::Node, [TcpSocketPermissions::NodeBind]),
        ]
    }

    /// The rules that let `source` send UDP datagrams to any host and receive
    /// the replies, such as to look up names.
    ///
    /// Some clients bind the socket before they send, so this grants `bind`,
    /// and `node_bind` on the address. It leaves out `name_bind`, which the
    /// kernel checks for ports outside the range it picks from itself. To
    /// serve one of those, use
    /// [`open_udp_listener`](EntityStatement::open_udp_listener).
    pub(crate) fn open_udp_socket(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    UdpSocketPermissions::Bind,
                    UdpSocketPermissions::Connect,
                    UdpSocketPermissions::Create,
                    UdpSocketPermissions::GetAttr,
                    UdpSocketPermissions::GetOpt,
                    UdpSocketPermissions::Ioctl,
                    UdpSocketPermissions::Read,
                    UdpSocketPermissions::SetOpt,
                    UdpSocketPermissions::Shutdown,
                    UdpSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(source, Domain::Node, [UdpSocketPermissions::NodeBind]),
        ]
    }

    /// The rules that let `source` serve UDP on any port: those of
    /// [`open_udp_socket`](EntityStatement::open_udp_socket), and `name_bind`
    /// on the port.
    ///
    /// UDP has no connections to accept, so a server can also send to any
    /// host.
    pub(crate) fn open_udp_listener(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        let mut statements = EntityStatement::open_udp_socket(source);
        statements.push(EntityStatement::allow(
            source,
            Domain::Port,
            [UdpSocketPermissions::NameBind],
        ));
        statements
    }

    /// The rules that let `source` ping hosts, through ICMP echo sockets
    /// (`SOCK_DGRAM` with `IPPROTO_ICMP`).
    ///
    /// Programs that ping through a raw socket, or use the rest of ICMP, need
    /// [`open_raw_socket`](EntityStatement::open_raw_socket) instead.
    pub(crate) fn open_icmp_socket(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    IcmpSocketPermissions::Bind,
                    IcmpSocketPermissions::Connect,
                    IcmpSocketPermissions::Create,
                    IcmpSocketPermissions::GetAttr,
                    IcmpSocketPermissions::GetOpt,
                    IcmpSocketPermissions::Ioctl,
                    IcmpSocketPermissions::Read,
                    IcmpSocketPermissions::SetOpt,
                    IcmpSocketPermissions::Shutdown,
                    IcmpSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(source, Domain::Node, [IcmpSocketPermissions::NodeBind]),
        ]
    }

    /// The rules that let `source` send and receive raw IP packets, for
    /// protocols without a socket class of their own, such as ICMP and OSPF.
    ///
    /// iptables needs these too: it reads and replaces its tables through
    /// options of a raw socket.
    pub(crate) fn open_raw_socket(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    RawipSocketPermissions::Bind,
                    RawipSocketPermissions::Connect,
                    RawipSocketPermissions::Create,
                    RawipSocketPermissions::GetAttr,
                    RawipSocketPermissions::GetOpt,
                    RawipSocketPermissions::Ioctl,
                    RawipSocketPermissions::Read,
                    RawipSocketPermissions::SetOpt,
                    RawipSocketPermissions::Shutdown,
                    RawipSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(source, Domain::Node, [RawipSocketPermissions::NodeBind]),
        ]
    }

    /// The rules that let `source` connect to and serve SCTP, on any port and
    /// address.
    ///
    /// Both directions are one helper, unlike TCP: only workloads that run
    /// arbitrary programs use SCTP, and those need both.
    pub(crate) fn open_sctp_socket(source: impl Into<Source>) -> Vec<EntityStatement> {
        let source = source.into();
        vec![
            EntityStatement::allow(
                source,
                Target::SelfDomain,
                [
                    SctpSocketPermissions::Accept,
                    SctpSocketPermissions::Bind,
                    SctpSocketPermissions::Connect,
                    SctpSocketPermissions::Create,
                    SctpSocketPermissions::GetAttr,
                    SctpSocketPermissions::GetOpt,
                    SctpSocketPermissions::Ioctl,
                    SctpSocketPermissions::Listen,
                    SctpSocketPermissions::Read,
                    SctpSocketPermissions::SetOpt,
                    SctpSocketPermissions::Shutdown,
                    SctpSocketPermissions::Write,
                ],
            ),
            EntityStatement::allow(
                source,
                Domain::Port,
                [
                    SctpSocketPermissions::NameBind,
                    SctpSocketPermissions::NameConnect,
                ],
            ),
            EntityStatement::allow(source, Domain::Node, [SctpSocketPermissions::NodeBind]),
        ]
    }
}

impl CompileCILRules for EntityStatement {
    /// The CIL statement this statement compiles to.
    fn rules(&self) -> Vec<CILStatement> {
        match self {
            EntityStatement::Allow {
                source,
                target,
                class,
                permissions,
            } => vec![CILStatement::Allow {
                source: *source,
                target: *target,
                class: *class,
                permissions: permissions.clone(),
            }],
            EntityStatement::TypeTransition {
                source,
                target,
                class,
                result,
            } => vec![CILStatement::TypeTransition {
                source: *source,
                target: *target,
                class: *class,
                result: *result,
            }],
        }
    }
}

/// The `create` permission of `class`, for the classes of objects created
/// under a name in a directory. `None` for every other class.
fn create_permission(class: ObjectClass) -> Option<Permission> {
    Some(match class {
        ObjectClass::File => FilePermissions::Create.into(),
        ObjectClass::Dir => DirPermissions::Create.into(),
        ObjectClass::LnkFile => LnkFilePermissions::Create.into(),
        ObjectClass::ChrFile => ChrFilePermissions::Create.into(),
        ObjectClass::BlkFile => BlkFilePermissions::Create.into(),
        ObjectClass::SockFile => SockFilePermissions::Create.into(),
        ObjectClass::FifoFile => FifoFilePermissions::Create.into(),
        _ => return None,
    })
}
