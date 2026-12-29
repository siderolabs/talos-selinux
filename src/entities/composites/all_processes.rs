// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by every process (`any_p`).

use std::collections::HashSet;

use strum::IntoEnumIterator;

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
    classes::permissions::{
        alg_socket::AlgSocketPermissions, appletalk_socket::AppletalkSocketPermissions,
        association::AssociationPermissions, atmpvc_socket::AtmpvcSocketPermissions,
        atmsvc_socket::AtmsvcSocketPermissions, ax25_socket::Ax25SocketPermissions,
        bluetooth_socket::BluetoothSocketPermissions, caif_socket::CaifSocketPermissions,
        can_socket::CanSocketPermissions, chr_file::ChrFilePermissions,
        decnet_socket::DecnetSocketPermissions, dir::DirPermissions, file::FilePermissions,
        icmp_socket::IcmpSocketPermissions, ieee802154_socket::Ieee802154SocketPermissions,
        infiniband_endport::InfinibandEndportPermissions,
        infiniband_pkey::InfinibandPkeyPermissions, ipx_socket::IpxSocketPermissions,
        irda_socket::IrdaSocketPermissions, isdn_socket::IsdnSocketPermissions,
        iucv_socket::IucvSocketPermissions, kcm_socket::KcmSocketPermissions,
        key_socket::KeySocketPermissions, llc_socket::LlcSocketPermissions,
        mctp_socket::MctpSocketPermissions, netif::NetifPermissions,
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
        netlink_xfrm_socket::NetlinkXfrmSocketPermissions, netrom_socket::NetromSocketPermissions,
        nfc_socket::NfcSocketPermissions, packet_socket::PacketSocketPermissions,
        phonet_socket::PhonetSocketPermissions, pppox_socket::PppoxSocketPermissions,
        process::ProcessPermissions, qipcrtr_socket::QipcrtrSocketPermissions,
        rawip_socket::RawipSocketPermissions, rds_socket::RdsSocketPermissions,
        rose_socket::RoseSocketPermissions, rxrpc_socket::RxrpcSocketPermissions,
        sctp_socket::SctpSocketPermissions, security::SecurityPermissions,
        smc_socket::SmcSocketPermissions, socket::SocketPermissions,
        tcp_socket::TcpSocketPermissions, tipc_socket::TipcSocketPermissions,
        tun_socket::TunSocketPermissions, udp_socket::UdpSocketPermissions,
        unix_dgram_socket::UnixDgramSocketPermissions,
        unix_stream_socket::UnixStreamSocketPermissions, vsock_socket::VsockSocketPermissions,
        x25_socket::X25SocketPermissions, xdp_socket::XdpSocketPermissions,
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
                    // Every process may bind to and connect to any port, and
                    // bind to any node address. There is no `dccp_socket`
                    // class, as Linux dropped DCCP in 6.16.
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Port,
                        [
                            SctpSocketPermissions::NameBind,
                            SctpSocketPermissions::NameConnect,
                        ],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Port,
                        [
                            TcpSocketPermissions::NameBind,
                            TcpSocketPermissions::NameConnect,
                        ],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Port,
                        [UdpSocketPermissions::NameBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Port,
                        [RawipSocketPermissions::NameBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Node,
                        [TcpSocketPermissions::NodeBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Node,
                        [UdpSocketPermissions::NodeBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Node,
                        [RawipSocketPermissions::NodeBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Node,
                        [SctpSocketPermissions::NodeBind],
                    ),
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Node,
                        [IcmpSocketPermissions::NodeBind],
                    ),
                    // Every process may send and receive on any interface.
                    Network::allow(
                        CD::AnyProcessDomain,
                        D::Netif,
                        [NetifPermissions::Egress, NetifPermissions::Ingress],
                    ),
                    // Every process may use the sockets of every process,
                    // short of relabeling them. `name_connect` and
                    // `node_bind` are left to the `port_t` and `node_t`
                    // rules above, and SCTP `association` is not granted.
                    any_p_sockets(SocketPermissions::all_but_relabel()),
                    any_p_sockets(
                        &TcpSocketPermissions::all_but_relabel()
                            - &HashSet::from([
                                TcpSocketPermissions::NameConnect,
                                TcpSocketPermissions::NodeBind,
                            ]),
                    ),
                    any_p_sockets(
                        &UdpSocketPermissions::all_but_relabel()
                            - &HashSet::from([UdpSocketPermissions::NodeBind]),
                    ),
                    any_p_sockets(
                        &RawipSocketPermissions::all_but_relabel()
                            - &HashSet::from([RawipSocketPermissions::NodeBind]),
                    ),
                    any_p_sockets(PacketSocketPermissions::all_but_relabel()),
                    any_p_sockets(KeySocketPermissions::all_but_relabel()),
                    any_p_sockets(AppletalkSocketPermissions::all_but_relabel()),
                    any_p_sockets(TunSocketPermissions::all_but_relabel()),
                    any_p_sockets(
                        &SctpSocketPermissions::all_but_relabel()
                            - &HashSet::from([
                                SctpSocketPermissions::NameConnect,
                                SctpSocketPermissions::NodeBind,
                                SctpSocketPermissions::Association,
                            ]),
                    ),
                    any_p_sockets(
                        &IcmpSocketPermissions::all_but_relabel()
                            - &HashSet::from([IcmpSocketPermissions::NodeBind]),
                    ),
                    any_p_sockets(Ax25SocketPermissions::all_but_relabel()),
                    any_p_sockets(IpxSocketPermissions::all_but_relabel()),
                    any_p_sockets(NetromSocketPermissions::all_but_relabel()),
                    any_p_sockets(AtmpvcSocketPermissions::all_but_relabel()),
                    any_p_sockets(X25SocketPermissions::all_but_relabel()),
                    any_p_sockets(RoseSocketPermissions::all_but_relabel()),
                    any_p_sockets(DecnetSocketPermissions::all_but_relabel()),
                    any_p_sockets(AtmsvcSocketPermissions::all_but_relabel()),
                    any_p_sockets(RdsSocketPermissions::all_but_relabel()),
                    any_p_sockets(IrdaSocketPermissions::all_but_relabel()),
                    any_p_sockets(PppoxSocketPermissions::all_but_relabel()),
                    any_p_sockets(LlcSocketPermissions::all_but_relabel()),
                    any_p_sockets(CanSocketPermissions::all_but_relabel()),
                    any_p_sockets(TipcSocketPermissions::all_but_relabel()),
                    any_p_sockets(BluetoothSocketPermissions::all_but_relabel()),
                    any_p_sockets(IucvSocketPermissions::all_but_relabel()),
                    any_p_sockets(RxrpcSocketPermissions::all_but_relabel()),
                    any_p_sockets(IsdnSocketPermissions::all_but_relabel()),
                    any_p_sockets(PhonetSocketPermissions::all_but_relabel()),
                    any_p_sockets(Ieee802154SocketPermissions::all_but_relabel()),
                    any_p_sockets(CaifSocketPermissions::all_but_relabel()),
                    any_p_sockets(AlgSocketPermissions::all_but_relabel()),
                    any_p_sockets(NfcSocketPermissions::all_but_relabel()),
                    any_p_sockets(VsockSocketPermissions::all_but_relabel()),
                    any_p_sockets(KcmSocketPermissions::all_but_relabel()),
                    any_p_sockets(QipcrtrSocketPermissions::all_but_relabel()),
                    any_p_sockets(SmcSocketPermissions::all_but_relabel()),
                    any_p_sockets(XdpSocketPermissions::all_but_relabel()),
                    any_p_sockets(MctpSocketPermissions::all_but_relabel()),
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

/// Every process may use the sockets of every process, with `permissions`.
fn any_p_sockets<P: PermissionSet>(permissions: impl IntoIterator<Item = P>) -> Network {
    Network::allow(CD::AnyProcessDomain, CD::AnyProcessDomain, permissions)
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
