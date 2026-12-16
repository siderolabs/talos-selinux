// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! machined, PID 1.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        composites::CompositePermission,
        permissions::{
            chr_file::ChrFilePermissions, dir::DirPermissions, file::FilePermissions,
            filesystem::FilesystemPermissions, netlink_audit_socket::NetlinkAuditSocketPermissions,
            netlink_fib_lookup_socket::NetlinkFibLookupSocketPermissions,
            netlink_generic_socket::NetlinkGenericSocketPermissions,
            netlink_netfilter_socket::NetlinkNetfilterSocketPermissions,
            netlink_nflog_socket::NetlinkNflogSocketPermissions,
            netlink_route_socket::NetlinkRouteSocketPermissions,
            netlink_socket::NetlinkSocketPermissions,
            netlink_tcpdiag_socket::NetlinkTcpdiagSocketPermissions,
            netlink_xfrm_socket::NetlinkXfrmSocketPermissions, process::ProcessPermissions,
            unix_stream_socket::UnixStreamSocketPermissions,
        },
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// machined, PID 1.
pub(super) struct Machined;

impl Entity for Machined {
    fn statements(&self) -> Vec<ES> {
        [
            // Run udevadm and host binaries in machined's own domain.
            ES::exec(D::Init, D::UdevExec, ExecInto::Own),
            ES::exec(D::Init, D::BinExec, ExecInto::Own),
            // Start the services, each in the domain machined asks for.
            // Several of them share an executable, and machined runs udevadm
            // in its own domain, so no type transition can pick the domain.
            [
                (D::UdevExec, D::Udev),
                (D::InitExec, D::Dashboard),
                (D::InitExec, D::Sandboxd),
                (D::ContainerdExec, D::SystemContainerd),
                (D::ContainerdExec, D::PodCRIContainerd),
            ]
            .into_iter()
            .flat_map(|(executable, domain)| {
                ES::exec(D::Init, executable, ExecInto::Requested(domain))
            })
            .collect(),
            // Run modprobe to load modules. That modprobe runs in udev_t,
            // which has the module permissions.
            ES::exec(D::Init, D::ModprobeExec, ExecInto::Auto(D::Udev)),
            vec![
                // Full control of udevd and that modprobe.
                ES::allow(D::Init, Target::Domain(D::Udev), ProcessPermissions::iter()),
                // udevadm talks to udevd over its control socket.
                ES::allow(
                    D::Init,
                    Target::Domain(D::Udev),
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
                // TODO: `(typetransition init_t run_t dir "mdadm"
                // mdadm_run_t)`, which labels the /run/mdadm that mdmonitor
                // creates, needs named transitions.
                //
                // mdmonitor manages /run/mdadm, and the map, lock and
                // temporary files in it.
                ES::allow(
                    D::Init,
                    Target::Domain(D::MdadmRun),
                    [
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Search,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Write,
                        DirPermissions::AddName,
                        DirPermissions::RemoveName,
                    ],
                ),
                ES::allow(
                    D::Init,
                    Target::Domain(D::MdadmRun),
                    [
                        FilePermissions::Create,
                        FilePermissions::Read,
                        FilePermissions::Write,
                        FilePermissions::Open,
                        FilePermissions::GetAttr,
                        FilePermissions::Lock,
                        FilePermissions::Rename,
                        FilePermissions::Unlink,
                    ],
                ),
                // Talos grants the next rules through the `any_f` file
                // attribute, which k8s_conf_t is in. They stand in for it
                // until file attributes are modelled.
                //
                // Mount the /etc/kubernetes tmpfs with the k8s_conf_t label,
                // and unmount it (subset: filesystem).
                ES::allow(
                    D::Init,
                    Target::Domain(D::K8sConf),
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::RelabelTo,
                    ],
                ),
                // Write the kubelet's configuration, PKI and static pod
                // manifests under /etc/kubernetes (subset: dir, file).
                ES::allow(
                    D::Init,
                    Target::Domain(D::K8sConf),
                    [
                        DirPermissions::AddName,
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::RemoveName,
                        DirPermissions::Rmdir,
                        DirPermissions::Search,
                        DirPermissions::SetAttr,
                        DirPermissions::Write,
                    ],
                ),
                ES::allow(
                    D::Init,
                    Target::Domain(D::K8sConf),
                    [
                        FilePermissions::Create,
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Rename,
                        FilePermissions::SetAttr,
                        FilePermissions::Unlink,
                        FilePermissions::Write,
                    ],
                ),
                // virtqemud runs in machined's domain, and opens /dev/kvm to
                // probe what KVM supports (KVM_CHECK_EXTENSION and friends)
                // before it starts a guest.
                ES::allow(
                    D::Init,
                    D::KvmDevice,
                    [
                        ChrFilePermissions::GetAttr,
                        ChrFilePermissions::Open,
                        ChrFilePermissions::Read,
                        ChrFilePermissions::Write,
                        ChrFilePermissions::Ioctl,
                    ],
                ),
            ],
            // Signal every process.
            ES::allow_composite(D::Init, CD::AnyProcessDomain, CompositePermission::Signal),
            vec![
                // Own audit netlink socket: read audit records, manage the
                // audit rules and state, and relay userspace messages.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkAuditSocketPermissions::iter(),
                ),
                // Networking runs in machined, over its own netlink sockets.
                //
                // Links, addresses, routes, neighbors, rules and qdiscs
                // (rtnetlink).
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkRouteSocketPermissions::iter(),
                ),
                // nftables rules and conntrack (nfnetlink).
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkNetfilterSocketPermissions::iter(),
                ),
                // Route lookups in the FIB.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkFibLookupSocketPermissions::iter(),
                ),
                // Generic netlink families: WireGuard (KubeSpan), ethtool,
                // team and bonding helpers, nl80211.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkGenericSocketPermissions::iter(),
                ),
                // IPsec states and policies.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkXfrmSocketPermissions::iter(),
                ),
                // Socket diagnostics (sock_diag), to list open sockets.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkTcpdiagSocketPermissions::iter(),
                ),
                // Packets logged by nftables `log` rules (NFLOG).
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkNflogSocketPermissions::iter(),
                ),
                // Netlink protocols without a class of their own.
                ES::allow(
                    D::Init,
                    Target::SelfDomain,
                    NetlinkSocketPermissions::iter(),
                ),
            ],
        ]
        .concat()
    }
}
