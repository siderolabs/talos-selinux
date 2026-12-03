use std::{collections::HashSet, fmt::Display, hash::Hash};

use strum::{EnumIter, IntoEnumIterator};

pub(crate) mod alg_socket;
pub(crate) mod anon_inode;
pub(crate) mod appletalk_socket;
pub(crate) mod association;
pub(crate) mod atmpvc_socket;
pub(crate) mod atmsvc_socket;
pub(crate) mod ax25_socket;
pub(crate) mod binder;
pub(crate) mod blk_file;
pub(crate) mod bluetooth_socket;
pub(crate) mod bpf;
pub(crate) mod caif_socket;
pub(crate) mod can_socket;
pub(crate) mod cap2_userns;
pub(crate) mod cap_userns;
pub(crate) mod capability;
pub(crate) mod capability2;
pub(crate) mod chr_file;
pub(crate) mod decnet_socket;
pub(crate) mod dir;
pub(crate) mod fd;
pub(crate) mod fifo_file;
pub(crate) mod file;
pub(crate) mod filesystem;
pub(crate) mod icmp_socket;
pub(crate) mod ieee802154_socket;
pub(crate) mod infiniband_endport;
pub(crate) mod infiniband_pkey;
pub(crate) mod io_uring;
pub(crate) mod ipc;
pub(crate) mod ipx_socket;
pub(crate) mod irda_socket;
pub(crate) mod isdn_socket;
pub(crate) mod iucv_socket;
pub(crate) mod kcm_socket;
pub(crate) mod kernel_service;
pub(crate) mod key;
pub(crate) mod key_socket;
pub(crate) mod llc_socket;
pub(crate) mod lnk_file;
pub(crate) mod mctp_socket;
pub(crate) mod memfd_file;
pub(crate) mod memprotect;
pub(crate) mod msg;
pub(crate) mod msgq;
pub(crate) mod netif;
pub(crate) mod netlink_audit_socket;
pub(crate) mod netlink_connector_socket;
pub(crate) mod netlink_crypto_socket;
pub(crate) mod netlink_dnrt_socket;
pub(crate) mod netlink_fib_lookup_socket;
pub(crate) mod netlink_generic_socket;
pub(crate) mod netlink_iscsi_socket;
pub(crate) mod netlink_kobject_uevent_socket;
pub(crate) mod netlink_netfilter_socket;
pub(crate) mod netlink_nflog_socket;
pub(crate) mod netlink_rdma_socket;
pub(crate) mod netlink_route_socket;
pub(crate) mod netlink_scsitransport_socket;
pub(crate) mod netlink_selinux_socket;
pub(crate) mod netlink_socket;
pub(crate) mod netlink_tcpdiag_socket;
pub(crate) mod netlink_xfrm_socket;
pub(crate) mod netrom_socket;
pub(crate) mod nfc_socket;
pub(crate) mod node;
pub(crate) mod packet;
pub(crate) mod packet_socket;
pub(crate) mod peer;
pub(crate) mod perf_event;
pub(crate) mod phonet_socket;
pub(crate) mod pppox_socket;
pub(crate) mod process;
pub(crate) mod process2;
pub(crate) mod qipcrtr_socket;
pub(crate) mod rawip_socket;
pub(crate) mod rds_socket;
pub(crate) mod rose_socket;
pub(crate) mod rxrpc_socket;
pub(crate) mod sctp_socket;
pub(crate) mod security;
pub(crate) mod sem;
pub(crate) mod shm;
pub(crate) mod smc_socket;
pub(crate) mod sock_file;
pub(crate) mod socket;
pub(crate) mod system;
pub(crate) mod tcp_socket;
pub(crate) mod tipc_socket;
pub(crate) mod tun_socket;
pub(crate) mod udp_socket;
pub(crate) mod unix_dgram_socket;
pub(crate) mod unix_stream_socket;
pub(crate) mod user_namespace;
pub(crate) mod vsock_socket;
pub(crate) mod x25_socket;
pub(crate) mod xdp_socket;

/// The set of permissions defined for a single SELinux object class.
///
/// Classes and permissions mirror the kernel's
/// `security/selinux/include/classmap.h`. The `Display` impl of each
/// permission yields its name exactly as it appears in CIL.
pub(crate) trait PermissionSet: Display + IntoEnumIterator + Eq + Hash + Sized {
    /// The object class these permissions belong to.
    const CLASS: ObjectClass;

    /// Every permission defined for this class.
    fn into_set() -> HashSet<Self> {
        Self::iter().collect::<HashSet<Self>>()
    }
}

/// An SELinux object class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum ObjectClass {
    Security,
    Process,
    Process2,
    System,
    Capability,
    Filesystem,
    File,
    Dir,
    Fd,
    LnkFile,
    ChrFile,
    BlkFile,
    SockFile,
    FifoFile,
    Socket,
    TcpSocket,
    UdpSocket,
    RawipSocket,
    Node,
    Netif,
    NetlinkSocket,
    PacketSocket,
    KeySocket,
    UnixStreamSocket,
    UnixDgramSocket,
    Sem,
    Msg,
    Msgq,
    Shm,
    Ipc,
    NetlinkRouteSocket,
    NetlinkTcpdiagSocket,
    NetlinkNflogSocket,
    NetlinkXfrmSocket,
    NetlinkSelinuxSocket,
    NetlinkIscsiSocket,
    NetlinkAuditSocket,
    NetlinkFibLookupSocket,
    NetlinkConnectorSocket,
    NetlinkNetfilterSocket,
    NetlinkDnrtSocket,
    Association,
    NetlinkKobjectUeventSocket,
    NetlinkGenericSocket,
    NetlinkScsitransportSocket,
    NetlinkRdmaSocket,
    NetlinkCryptoSocket,
    AppletalkSocket,
    Packet,
    Key,
    Memprotect,
    Peer,
    Capability2,
    KernelService,
    TunSocket,
    Binder,
    CapUserns,
    Cap2Userns,
    SctpSocket,
    IcmpSocket,
    Ax25Socket,
    IpxSocket,
    NetromSocket,
    AtmpvcSocket,
    X25Socket,
    RoseSocket,
    DecnetSocket,
    AtmsvcSocket,
    RdsSocket,
    IrdaSocket,
    PppoxSocket,
    LlcSocket,
    CanSocket,
    TipcSocket,
    BluetoothSocket,
    IucvSocket,
    RxrpcSocket,
    IsdnSocket,
    PhonetSocket,
    Ieee802154Socket,
    CaifSocket,
    AlgSocket,
    NfcSocket,
    VsockSocket,
    KcmSocket,
    QipcrtrSocket,
    SmcSocket,
    InfinibandPkey,
    InfinibandEndport,
    Bpf,
    XdpSocket,
    MctpSocket,
    PerfEvent,
    AnonInode,
    IoUring,
    UserNamespace,
    MemfdFile,
}

impl Display for ObjectClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ObjectClass::Security => write!(f, "security"),
            ObjectClass::Process => write!(f, "process"),
            ObjectClass::Process2 => write!(f, "process2"),
            ObjectClass::System => write!(f, "system"),
            ObjectClass::Capability => write!(f, "capability"),
            ObjectClass::Filesystem => write!(f, "filesystem"),
            ObjectClass::File => write!(f, "file"),
            ObjectClass::Dir => write!(f, "dir"),
            ObjectClass::Fd => write!(f, "fd"),
            ObjectClass::LnkFile => write!(f, "lnk_file"),
            ObjectClass::ChrFile => write!(f, "chr_file"),
            ObjectClass::BlkFile => write!(f, "blk_file"),
            ObjectClass::SockFile => write!(f, "sock_file"),
            ObjectClass::FifoFile => write!(f, "fifo_file"),
            ObjectClass::Socket => write!(f, "socket"),
            ObjectClass::TcpSocket => write!(f, "tcp_socket"),
            ObjectClass::UdpSocket => write!(f, "udp_socket"),
            ObjectClass::RawipSocket => write!(f, "rawip_socket"),
            ObjectClass::Node => write!(f, "node"),
            ObjectClass::Netif => write!(f, "netif"),
            ObjectClass::NetlinkSocket => write!(f, "netlink_socket"),
            ObjectClass::PacketSocket => write!(f, "packet_socket"),
            ObjectClass::KeySocket => write!(f, "key_socket"),
            ObjectClass::UnixStreamSocket => write!(f, "unix_stream_socket"),
            ObjectClass::UnixDgramSocket => write!(f, "unix_dgram_socket"),
            ObjectClass::Sem => write!(f, "sem"),
            ObjectClass::Msg => write!(f, "msg"),
            ObjectClass::Msgq => write!(f, "msgq"),
            ObjectClass::Shm => write!(f, "shm"),
            ObjectClass::Ipc => write!(f, "ipc"),
            ObjectClass::NetlinkRouteSocket => write!(f, "netlink_route_socket"),
            ObjectClass::NetlinkTcpdiagSocket => write!(f, "netlink_tcpdiag_socket"),
            ObjectClass::NetlinkNflogSocket => write!(f, "netlink_nflog_socket"),
            ObjectClass::NetlinkXfrmSocket => write!(f, "netlink_xfrm_socket"),
            ObjectClass::NetlinkSelinuxSocket => write!(f, "netlink_selinux_socket"),
            ObjectClass::NetlinkIscsiSocket => write!(f, "netlink_iscsi_socket"),
            ObjectClass::NetlinkAuditSocket => write!(f, "netlink_audit_socket"),
            ObjectClass::NetlinkFibLookupSocket => write!(f, "netlink_fib_lookup_socket"),
            ObjectClass::NetlinkConnectorSocket => write!(f, "netlink_connector_socket"),
            ObjectClass::NetlinkNetfilterSocket => write!(f, "netlink_netfilter_socket"),
            ObjectClass::NetlinkDnrtSocket => write!(f, "netlink_dnrt_socket"),
            ObjectClass::Association => write!(f, "association"),
            ObjectClass::NetlinkKobjectUeventSocket => write!(f, "netlink_kobject_uevent_socket"),
            ObjectClass::NetlinkGenericSocket => write!(f, "netlink_generic_socket"),
            ObjectClass::NetlinkScsitransportSocket => write!(f, "netlink_scsitransport_socket"),
            ObjectClass::NetlinkRdmaSocket => write!(f, "netlink_rdma_socket"),
            ObjectClass::NetlinkCryptoSocket => write!(f, "netlink_crypto_socket"),
            ObjectClass::AppletalkSocket => write!(f, "appletalk_socket"),
            ObjectClass::Packet => write!(f, "packet"),
            ObjectClass::Key => write!(f, "key"),
            ObjectClass::Memprotect => write!(f, "memprotect"),
            ObjectClass::Peer => write!(f, "peer"),
            ObjectClass::Capability2 => write!(f, "capability2"),
            ObjectClass::KernelService => write!(f, "kernel_service"),
            ObjectClass::TunSocket => write!(f, "tun_socket"),
            ObjectClass::Binder => write!(f, "binder"),
            ObjectClass::CapUserns => write!(f, "cap_userns"),
            ObjectClass::Cap2Userns => write!(f, "cap2_userns"),
            ObjectClass::SctpSocket => write!(f, "sctp_socket"),
            ObjectClass::IcmpSocket => write!(f, "icmp_socket"),
            ObjectClass::Ax25Socket => write!(f, "ax25_socket"),
            ObjectClass::IpxSocket => write!(f, "ipx_socket"),
            ObjectClass::NetromSocket => write!(f, "netrom_socket"),
            ObjectClass::AtmpvcSocket => write!(f, "atmpvc_socket"),
            ObjectClass::X25Socket => write!(f, "x25_socket"),
            ObjectClass::RoseSocket => write!(f, "rose_socket"),
            ObjectClass::DecnetSocket => write!(f, "decnet_socket"),
            ObjectClass::AtmsvcSocket => write!(f, "atmsvc_socket"),
            ObjectClass::RdsSocket => write!(f, "rds_socket"),
            ObjectClass::IrdaSocket => write!(f, "irda_socket"),
            ObjectClass::PppoxSocket => write!(f, "pppox_socket"),
            ObjectClass::LlcSocket => write!(f, "llc_socket"),
            ObjectClass::CanSocket => write!(f, "can_socket"),
            ObjectClass::TipcSocket => write!(f, "tipc_socket"),
            ObjectClass::BluetoothSocket => write!(f, "bluetooth_socket"),
            ObjectClass::IucvSocket => write!(f, "iucv_socket"),
            ObjectClass::RxrpcSocket => write!(f, "rxrpc_socket"),
            ObjectClass::IsdnSocket => write!(f, "isdn_socket"),
            ObjectClass::PhonetSocket => write!(f, "phonet_socket"),
            ObjectClass::Ieee802154Socket => write!(f, "ieee802154_socket"),
            ObjectClass::CaifSocket => write!(f, "caif_socket"),
            ObjectClass::AlgSocket => write!(f, "alg_socket"),
            ObjectClass::NfcSocket => write!(f, "nfc_socket"),
            ObjectClass::VsockSocket => write!(f, "vsock_socket"),
            ObjectClass::KcmSocket => write!(f, "kcm_socket"),
            ObjectClass::QipcrtrSocket => write!(f, "qipcrtr_socket"),
            ObjectClass::SmcSocket => write!(f, "smc_socket"),
            ObjectClass::InfinibandPkey => write!(f, "infiniband_pkey"),
            ObjectClass::InfinibandEndport => write!(f, "infiniband_endport"),
            ObjectClass::Bpf => write!(f, "bpf"),
            ObjectClass::XdpSocket => write!(f, "xdp_socket"),
            ObjectClass::MctpSocket => write!(f, "mctp_socket"),
            ObjectClass::PerfEvent => write!(f, "perf_event"),
            ObjectClass::AnonInode => write!(f, "anon_inode"),
            ObjectClass::IoUring => write!(f, "io_uring"),
            ObjectClass::UserNamespace => write!(f, "user_namespace"),
            ObjectClass::MemfdFile => write!(f, "memfd_file"),
        }
    }
}
