// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! An entity's policy, sorted into fixed buckets by what each rule lets the
//! entity do.
//!
//! Each bucket holds rules of a type of its own, defined in a module of its
//! own, which lower to [`EntityStatement`]s through [`Rule`]. The
//! allow-style buckets check, as each rule is built, that its permissions
//! are of classes that belong in that bucket (see [`Bucket::of`]). An
//! [`EntityPolicy`] compiles to CIL through [`CompileCILRules`].

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    cil::{CILStatement, CompileCILRules, Source, Target},
    classes::{ObjectClass, Permission},
    entities::statement::EntityStatement,
};

use self::{
    create::Create, devices::DeviceAccess, exec::Exec, files::FileAccess,
    filesystem::FilesystemAccess, ipc::Ipc, kernel::KernelAccess, network::Network,
    privileges::Privilege, processes::ProcessAccess, relabel::Relabel,
};

pub(crate) mod create;
pub(crate) mod devices;
pub(crate) mod exec;
pub(crate) mod files;
pub(crate) mod filesystem;
pub(crate) mod ipc;
pub(crate) mod kernel;
pub(crate) mod network;
pub(crate) mod privileges;
pub(crate) mod processes;
pub(crate) mod relabel;

/// A rule of an [`EntityPolicy`] bucket.
pub(crate) trait Rule {
    /// The statements this rule lowers to.
    fn statements(&self) -> Vec<EntityStatement>;
}

impl Rule for EntityStatement {
    /// The statement itself.
    fn statements(&self) -> Vec<EntityStatement> {
        vec![self.clone()]
    }
}

/// The statements an entity contributes, by what they let it do.
///
/// It holds no conditionals: an entity contributes those separately, through
/// [`Entity::conditionals`](super::Entity::conditionals).
///
/// Fill in the buckets the entity needs, and leave the rest to
/// [`Default`]:
///
/// ```ignore
/// EntityPolicy {
///     exec: vec![Exec::own(D::Udev, D::UdevExec)],
///     ..Default::default()
/// }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EntityPolicy {
    /// What it runs, and the domain each runs in.
    pub(crate) exec: Vec<Exec>,
    /// What it does to processes: signals, ptrace, transitions, file
    /// descriptors.
    pub(crate) processes: Vec<ProcessAccess>,
    /// The capabilities it holds.
    pub(crate) privileges: Vec<Privilege>,
    /// What it does with files, directories and links that already exist.
    pub(crate) files: Vec<FileAccess>,
    /// The filesystem objects it creates, and the types they get.
    pub(crate) create: Vec<Create>,
    /// The type changes it makes to filesystem objects.
    pub(crate) relabel: Vec<Relabel>,
    /// The device nodes it uses.
    pub(crate) devices: Vec<DeviceAccess>,
    /// What it does to whole filesystems (mounting, statfs, quotas), and
    /// the filesystems file types may live on (`associate`).
    pub(crate) filesystem: Vec<FilesystemAccess>,
    /// Who it talks to on the node: unix sockets, System V IPC, binder.
    pub(crate) ipc: Vec<Ipc>,
    /// Its network and netlink sockets.
    pub(crate) network: Vec<Network>,
    /// What it asks of the kernel itself: modules, the security server,
    /// keys, BPF.
    pub(crate) kernel: Vec<KernelAccess>,
    /// Statements that fit no bucket. Keep this rare: things that end up
    /// here probably mean a new bucket is needed.
    pub(crate) other: Vec<EntityStatement>,
}

impl CompileCILRules for EntityPolicy {
    /// The CIL statements of every rule, bucket by bucket, in the order the
    /// buckets are declared.
    ///
    /// Rules may lower to the same statement more than once, e.g. `process
    /// setexec` for each `Requested` exec of an entity that starts several
    /// domains. Those are kept.
    fn rules(&self) -> Vec<CILStatement> {
        // No `..`: a new bucket has to be added here too.
        let EntityPolicy {
            exec,
            processes,
            privileges,
            files,
            create,
            relabel,
            devices,
            filesystem,
            ipc,
            network,
            kernel,
            other,
        } = self;

        /// The CIL statements of each of `rules`, in order.
        fn lower<R: Rule>(rules: &[R]) -> Vec<CILStatement> {
            rules
                .iter()
                .flat_map(Rule::statements)
                .flat_map(|statement| statement.rules())
                .collect()
        }

        [
            lower(exec),
            lower(processes),
            lower(privileges),
            lower(files),
            lower(create),
            lower(relabel),
            lower(devices),
            lower(filesystem),
            lower(ipc),
            lower(network),
            lower(kernel),
            lower(other),
        ]
        .concat()
    }
}

/// The bucket that allow rules of a class belong in.
///
/// Exec, create and relabel rules are built only by their buckets' types,
/// out of classes that belong elsewhere (`file`, `dir`, `process`, ...), so no
/// class maps to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bucket {
    Processes,
    Privileges,
    Files,
    Devices,
    Filesystem,
    Ipc,
    Network,
    Kernel,
}

impl Bucket {
    /// The bucket allow rules of `class` belong in.
    ///
    /// There is no wildcard arm: a new class has to be given a bucket here.
    pub(crate) fn of(class: ObjectClass) -> Bucket {
        use ObjectClass as C;

        match class {
            C::Process | C::Process2 | C::Fd => Bucket::Processes,

            C::Capability | C::Capability2 | C::CapUserns | C::Cap2Userns | C::UserNamespace => {
                Bucket::Privileges
            }

            C::File
            | C::Dir
            | C::LnkFile
            | C::SockFile
            | C::FifoFile
            | C::AnonInode
            | C::MemfdFile => Bucket::Files,

            C::ChrFile | C::BlkFile => Bucket::Devices,

            C::Filesystem => Bucket::Filesystem,

            C::UnixStreamSocket
            | C::UnixDgramSocket
            | C::Sem
            | C::Msg
            | C::Msgq
            | C::Shm
            | C::Ipc
            | C::Binder => Bucket::Ipc,

            C::Socket
            | C::TcpSocket
            | C::UdpSocket
            | C::RawipSocket
            | C::Node
            | C::Netif
            | C::NetlinkSocket
            | C::PacketSocket
            | C::KeySocket
            | C::NetlinkRouteSocket
            | C::NetlinkTcpdiagSocket
            | C::NetlinkNflogSocket
            | C::NetlinkXfrmSocket
            | C::NetlinkSelinuxSocket
            | C::NetlinkIscsiSocket
            | C::NetlinkAuditSocket
            | C::NetlinkFibLookupSocket
            | C::NetlinkConnectorSocket
            | C::NetlinkNetfilterSocket
            | C::NetlinkDnrtSocket
            | C::Association
            | C::NetlinkKobjectUeventSocket
            | C::NetlinkGenericSocket
            | C::NetlinkScsitransportSocket
            | C::NetlinkRdmaSocket
            | C::NetlinkCryptoSocket
            | C::AppletalkSocket
            | C::Packet
            | C::Peer
            | C::TunSocket
            | C::SctpSocket
            | C::IcmpSocket
            | C::Ax25Socket
            | C::IpxSocket
            | C::NetromSocket
            | C::AtmpvcSocket
            | C::X25Socket
            | C::RoseSocket
            | C::DecnetSocket
            | C::AtmsvcSocket
            | C::RdsSocket
            | C::IrdaSocket
            | C::PppoxSocket
            | C::LlcSocket
            | C::CanSocket
            | C::TipcSocket
            | C::BluetoothSocket
            | C::IucvSocket
            | C::RxrpcSocket
            | C::IsdnSocket
            | C::PhonetSocket
            | C::Ieee802154Socket
            | C::CaifSocket
            | C::AlgSocket
            | C::NfcSocket
            | C::VsockSocket
            | C::KcmSocket
            | C::QipcrtrSocket
            | C::SmcSocket
            | C::InfinibandPkey
            | C::InfinibandEndport
            | C::XdpSocket
            | C::MctpSocket => Bucket::Network,

            C::Security
            | C::System
            | C::Key
            | C::Memprotect
            | C::KernelService
            | C::Bpf
            | C::PerfEvent
            | C::IoUring => Bucket::Kernel,
        }
    }
}

/// Permissions granted to `source` on objects of `target`, of any classes
/// that belong in one bucket. The body of the allow-style bucket types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    source: Source,
    target: Target,
    permissions: BTreeSet<Permission>,
}

impl Grant {
    /// `source` granted `permissions` on objects of `target`, for `bucket`.
    ///
    /// # Panics
    ///
    /// When `permissions` is empty, or holds a permission of a class that
    /// belongs in another bucket.
    fn new(
        bucket: Bucket,
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = impl Into<Permission>>,
    ) -> Grant {
        let source = source.into();
        let target = target.into();
        let permissions: BTreeSet<Permission> = permissions.into_iter().map(Into::into).collect();
        assert!(
            !permissions.is_empty(),
            "grant of {source} on {target} under {bucket:?} grants no permissions"
        );
        for permission in &permissions {
            let class = permission.class();
            let belongs = Bucket::of(class);
            assert!(
                belongs == bucket,
                "grant of {source} on {target} ({class} {permission}) is filed under {bucket:?}, \
                 but {class} belongs under {belongs:?}",
            );
        }

        Grant {
            source,
            target,
            permissions,
        }
    }
}

impl Rule for Grant {
    /// One allow rule for each class the permissions span, in the order the
    /// classes are defined.
    fn statements(&self) -> Vec<EntityStatement> {
        let mut by_class: BTreeMap<ObjectClass, BTreeSet<Permission>> = BTreeMap::new();
        for permission in &self.permissions {
            by_class
                .entry(permission.class())
                .or_default()
                .insert(*permission);
        }

        by_class
            .into_iter()
            .map(|(class, permissions)| EntityStatement::Allow {
                source: self.source,
                target: self.target,
                class,
                permissions,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EntityPolicy, Rule, exec::Exec, files::FileAccess, filesystem::FilesystemAccess, ipc::Ipc,
        kernel::KernelAccess, network::Network,
    };
    use crate::{
        cil::{CILStatement, CompileCILRules, Target},
        classes::{
            ObjectClass, Permission,
            permissions::{
                chr_file::ChrFilePermissions, file::FilePermissions,
                filesystem::FilesystemPermissions, sock_file::SockFilePermissions,
                tcp_socket::TcpSocketPermissions, udp_socket::UdpSocketPermissions,
                unix_dgram_socket::UnixDgramSocketPermissions,
                unix_stream_socket::UnixStreamSocketPermissions,
            },
        },
        domains::{composites::CompositeDomain as CD, domain::Domain as D},
        entities::statement::{EntityStatement as ES, ExecInto},
    };

    /// The CIL statements `statements` compile to.
    fn compile(statements: &[ES]) -> Vec<CILStatement> {
        statements.iter().flat_map(CompileCILRules::rules).collect()
    }

    #[test]
    fn rules_follow_bucket_order() {
        let files = FileAccess::allow(D::Udev, D::UdevRules, [FilePermissions::Read]);
        let exec = Exec::own(D::Udev, D::UdevExec);
        let policy = EntityPolicy {
            // Declared after exec, but filled in first.
            files: vec![files.clone()],
            exec: vec![exec],
            ..Default::default()
        };

        assert_eq!(
            policy.rules(),
            compile(&[exec.statements(), files.statements()].concat())
        );
    }

    #[test]
    fn exec_matches_the_statement_helper() {
        assert_eq!(
            Exec::auto(D::Init, D::ModprobeExec, D::Udev).statements(),
            ES::exec(D::Init, D::ModprobeExec, ExecInto::Auto(D::Udev)),
        );
    }

    #[test]
    fn grant_lowers_to_one_allow_per_class() {
        let classes: Vec<ObjectClass> = FileAccess::read(D::Udev, D::UdevRules)
            .statements()
            .into_iter()
            .map(|statement| match statement {
                ES::Allow { class, .. } => class,
                other => panic!("expected an allow rule, got {other:?}"),
            })
            .collect();

        assert_eq!(
            classes,
            [ObjectClass::File, ObjectClass::Dir, ObjectClass::LnkFile]
        );
    }

    #[test]
    #[should_panic(expected = "belongs under Devices")]
    fn misfiled_grant_panics() {
        FileAccess::allow(D::Init, D::KvmDevice, [ChrFilePermissions::Open]);
    }

    #[test]
    #[should_panic(expected = "belongs under Filesystem")]
    fn filesystem_permissions_belong_in_their_own_bucket() {
        KernelAccess::allow(D::Init, D::Fs, [FilesystemPermissions::Mount]);
    }

    /// Whether `rule` grants `permission` on `target`.
    fn grants(
        rule: &Network,
        target: impl Into<Target>,
        permission: impl Into<Permission>,
    ) -> bool {
        let (wanted, permission) = (target.into(), permission.into());
        rule.statements().iter().any(|statement| {
            matches!(statement, ES::Allow { target, permissions, .. }
                if *target == wanted && permissions.contains(&permission))
        })
    }

    /// The socket rules are only about the source's own sockets, and the
    /// ports and addresses they use.
    #[test]
    fn sockets_are_the_sources_own() {
        for rule in [
            Network::open_tcp_socket(CD::Pod),
            Network::open_tcp_listener(CD::Pod),
            Network::open_udp_socket(CD::Pod),
            Network::open_udp_listener(CD::Pod),
            Network::open_icmp_socket(CD::Pod),
            Network::open_raw_socket(CD::Pod),
            Network::open_sctp_socket(CD::Pod),
        ] {
            for statement in rule.statements() {
                let ES::Allow { source, target, .. } = &statement else {
                    panic!("expected an allow rule, got {statement:?}");
                };
                assert_eq!(*source, CD::Pod.into());
                assert!(
                    [Target::SelfDomain, D::Port.into(), D::Node.into()].contains(target),
                    "{rule:?} grants access to {target}"
                );
            }
        }
    }

    #[test]
    fn tcp_sockets_connect_and_tcp_listeners_listen() {
        let socket = Network::open_tcp_socket(D::Etcd);
        assert!(grants(&socket, D::Port, TcpSocketPermissions::NameConnect));
        assert!(!grants(&socket, D::Port, TcpSocketPermissions::NameBind));
        assert!(!grants(
            &socket,
            Target::SelfDomain,
            TcpSocketPermissions::Listen
        ));

        let listener = Network::open_tcp_listener(D::Etcd);
        assert!(grants(&listener, D::Port, TcpSocketPermissions::NameBind));
        assert!(!grants(
            &listener,
            D::Port,
            TcpSocketPermissions::NameConnect
        ));
        assert!(!grants(
            &listener,
            Target::SelfDomain,
            TcpSocketPermissions::Connect
        ));
    }

    #[test]
    fn only_udp_listeners_pick_their_port() {
        let socket = Network::open_udp_socket(D::Etcd);
        assert!(grants(
            &socket,
            Target::SelfDomain,
            UdpSocketPermissions::Bind
        ));
        assert!(!grants(&socket, D::Port, UdpSocketPermissions::NameBind));

        let listener = Network::open_udp_listener(D::Etcd);
        assert!(grants(&listener, D::Port, UdpSocketPermissions::NameBind));
    }

    /// Listening on a unix socket and connecting to it are separate: only the
    /// client gets `connectto` or `sendto`, and `write` on the socket file.
    #[test]
    fn unix_listeners_do_not_connect() {
        let connects = |rule: &Ipc| {
            rule.statements().iter().any(|statement| {
                matches!(statement, ES::Allow { permissions, .. }
                    if permissions.contains(&UnixStreamSocketPermissions::ConnectTo.into())
                        || permissions.contains(&UnixDgramSocketPermissions::SendTo.into())
                        || permissions.contains(&SockFilePermissions::Write.into()))
            })
        };

        assert!(connects(&Ipc::connect_stream(
            D::Apid,
            D::Init,
            D::MachineSocket
        )));
        assert!(!connects(&Ipc::listen_stream(D::Init, D::MachineSocket)));

        assert!(connects(&Ipc::connect_dgram(
            D::Apid,
            D::Init,
            D::MachineSocket
        )));
        assert!(!connects(&Ipc::listen_dgram(D::Init, D::MachineSocket)));
    }

    #[test]
    fn associate_lowers_to_one_filesystem_allow() {
        assert_eq!(
            FilesystemAccess::associate(D::Ephemeral, D::Fs).statements(),
            vec![ES::Allow {
                source: D::Ephemeral.into(),
                target: D::Fs.into(),
                class: ObjectClass::Filesystem,
                permissions: [FilesystemPermissions::Associate.into()].into(),
            }]
        );
    }
}
