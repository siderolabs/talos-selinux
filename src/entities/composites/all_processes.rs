// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by every process (`any_p`).

use std::collections::HashSet;

use strum::IntoEnumIterator;

use crate::{
    cil::{Source, Target},
    classes::permissions::{
        association::AssociationPermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
        file::FilePermissions, infiniband_endport::InfinibandEndportPermissions,
        infiniband_pkey::InfinibandPkeyPermissions, netif::NetifPermissions,
        netlink_audit_socket::NetlinkAuditSocketPermissions,
        netlink_connector_socket::NetlinkConnectorSocketPermissions,
        netlink_crypto_socket::NetlinkCryptoSocketPermissions,
        netlink_dnrt_socket::NetlinkDnrtSocketPermissions,
        netlink_fib_lookup_socket::NetlinkFibLookupSocketPermissions,
        netlink_generic_socket::NetlinkGenericSocketPermissions,
        netlink_iscsi_socket::NetlinkIscsiSocketPermissions,
        netlink_kobject_uevent_socket::NetlinkKobjectUeventSocketPermissions,
        netlink_netfilter_socket::NetlinkNetfilterSocketPermissions,
        netlink_nflog_socket::NetlinkNflogSocketPermissions,
        netlink_rdma_socket::NetlinkRdmaSocketPermissions,
        netlink_route_socket::NetlinkRouteSocketPermissions,
        netlink_scsitransport_socket::NetlinkScsitransportSocketPermissions,
        netlink_selinux_socket::NetlinkSelinuxSocketPermissions,
        netlink_socket::NetlinkSocketPermissions,
        netlink_tcpdiag_socket::NetlinkTcpdiagSocketPermissions,
        netlink_xfrm_socket::NetlinkXfrmSocketPermissions, process::ProcessPermissions,
        security::SecurityPermissions, unix_dgram_socket::UnixDgramSocketPermissions,
        unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, files::FileAccess, ipc::Ipc, kernel::KernelAccess,
            network::Network, processes::ProcessAccess,
        },
    },
};

/// Rules shared by every process.
pub(super) struct AllProcesses;

impl Entity for AllProcesses {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            processes: vec![
                // Every process may start threads and child processes. They
                // stay in its domain: running a program in another one is
                // an `Exec` of the domain's own entity.
                ProcessAccess::allow(
                    CD::AnyProcessDomain,
                    Target::SelfDomain,
                    [ProcessPermissions::Fork],
                ),
            ],
            devices: vec![
                // Every process may use /dev/null and /dev/zero. Neither
                // driver has ioctls of its own. `ioctl` is granted so that
                // the usual isatty() probe gets ENOTTY, not a denial.
                DeviceAccess::read_write_chr(CD::AnyProcessDomain, D::NullDevice),
                // Shells open /dev/null to append with `>>`.
                DeviceAccess::allow(
                    CD::AnyProcessDomain,
                    D::NullDevice,
                    [ChrFilePermissions::Append],
                ),
            ],
            files: vec![
                // Every process may read selinuxfs.
                FileAccess::allow(
                    CD::AnyProcessDomain,
                    D::Selinuxfs,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    CD::AnyProcessDomain,
                    D::Selinuxfs,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
                // Every process may read information about processes,
                // devices and the kernel, its own cgroups, and configuration
                // such as time zone data.
                FileAccess::read(CD::AnyProcessDomain, D::Procfs),
                FileAccess::read(CD::AnyProcessDomain, D::Sysfs),
                FileAccess::read(CD::AnyProcessDomain, D::ProcCmdline),
                FileAccess::read(CD::AnyProcessDomain, D::Cgroup),
                FileAccess::read(CD::AnyProcessDomain, D::Etc),
            ],
            ipc: vec![
                // Every process may use its own unix sockets, short of
                // relabeling them. Connecting to a listening stream socket
                // (`connectto`) is not granted here.
                Ipc::allow(
                    CD::AnyProcessDomain,
                    Target::SelfDomain,
                    &UnixStreamSocketPermissions::all_but_relabel()
                        - &HashSet::from([UnixStreamSocketPermissions::ConnectTo]),
                ),
                Ipc::allow(
                    CD::AnyProcessDomain,
                    Target::SelfDomain,
                    UnixDgramSocketPermissions::all_but_relabel(),
                ),
            ],
            // TODO: trim these to what processes need.
            network: [
                vec![
                    // No process gets network sockets here: each entity
                    // opens the ones it needs. Those that have one may send
                    // and receive on any interface.
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Netif,
                        [NetifPermissions::Egress, NetifPermissions::Ingress],
                    ),
                    // IPsec: every process may use security associations of
                    // its own, and unlabeled ones.
                    Network::own_sockets::<AssociationPermissions>(CD::AnyProcessDomain),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Unlabeled,
                        AssociationPermissions::iter(),
                    ),
                    // InfiniBand: every process may use any partition key,
                    // and manage the subnet through any end port.
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Unlabeled,
                        [InfinibandPkeyPermissions::Access],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Unlabeled,
                        [InfinibandEndportPermissions::ManageSubnet],
                    ),
                ],
                // Every process may use its own netlink sockets.
                netlink_full(CD::AnyProcessDomain, Target::SelfDomain),
                // TODO: this rule's source is the host's processes, not
                // `any_p`; it belongs with a host composite entity.
                //
                // Every process on the host may use the netlink sockets of
                // every process.
                netlink_full(CD::Host, CD::AnyProcessDomain),
            ]
            .concat(),
            kernel: vec![
                // TODO: add a neverallow for `load_policy` and `setenforce`:
                // the policy is loaded by the initramfs init and mustn't be
                // modified.
                //
                // Every process may query the policy, and validate
                // transitions against it.
                KernelAccess::allow(
                    CD::AnyProcessDomain,
                    D::Security,
                    [
                        SecurityPermissions::CheckContext,
                        SecurityPermissions::ComputeAv,
                        SecurityPermissions::ComputeCreate,
                        SecurityPermissions::ComputeMember,
                        SecurityPermissions::ComputeRelabel,
                        SecurityPermissions::ComputeUser,
                        SecurityPermissions::ReadPolicy,
                        SecurityPermissions::SetCheckReqProt,
                        SecurityPermissions::ValidateTrans,
                    ],
                ),
            ],
            ..Default::default()
        }
    }
}

/// `source` may use the netlink sockets of `target`, with every permission
/// but relabeling and `nlmsg`.
///
/// `nlmsg` is only checked under the `netlink_xperm` policy capability,
/// which this policy doesn't enable.
fn netlink_full(source: impl Into<Source>, target: impl Into<Target>) -> Vec<Network> {
    let source = source.into();
    let target = target.into();

    vec![
        Network::allow(source, target, NetlinkSocketPermissions::all_but_relabel()),
        Network::allow(
            source,
            target,
            &NetlinkRouteSocketPermissions::all_but_relabel()
                - &HashSet::from([NetlinkRouteSocketPermissions::Nlmsg]),
        ),
        Network::allow(
            source,
            target,
            &NetlinkTcpdiagSocketPermissions::all_but_relabel()
                - &HashSet::from([NetlinkTcpdiagSocketPermissions::Nlmsg]),
        ),
        Network::allow(
            source,
            target,
            NetlinkNflogSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            &NetlinkXfrmSocketPermissions::all_but_relabel()
                - &HashSet::from([NetlinkXfrmSocketPermissions::Nlmsg]),
        ),
        Network::allow(
            source,
            target,
            NetlinkSelinuxSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            &NetlinkAuditSocketPermissions::all_but_relabel()
                - &HashSet::from([NetlinkAuditSocketPermissions::Nlmsg]),
        ),
        Network::allow(
            source,
            target,
            NetlinkDnrtSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkKobjectUeventSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkIscsiSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkFibLookupSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkConnectorSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkNetfilterSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkGenericSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkScsitransportSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkRdmaSocketPermissions::all_but_relabel(),
        ),
        Network::allow(
            source,
            target,
            NetlinkCryptoSocketPermissions::all_but_relabel(),
        ),
    ]
}
