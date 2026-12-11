use std::{
    cmp::Ordering,
    collections::HashSet,
    fmt::{self, Display, Formatter},
    hash::Hash,
};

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
pub(crate) mod composites;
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
/// `security/selinux/include/classmap.h`. `Display` renders the exact
/// CIL name for the permission.
pub(crate) trait PermissionSet:
    Display + IntoEnumIterator + Eq + Hash + Copy + Into<Permission>
{
    /// The object class these permissions belong to.
    const CLASS: ObjectClass;

    /// Every permission defined for this class.
    fn into_set() -> HashSet<Self> {
        Self::iter().collect::<HashSet<Self>>()
    }
}

/// `Class = "cil_name" => module::Permissions` entries: [`ObjectClass`],
/// [`Permission`], and the mappings between the two.
///
/// A class's CIL name is the string given for it, independent of any symbol in
/// the source. Each entry is checked at compile time against the permission
/// set's own [`PermissionSet::CLASS`].
macro_rules! classes {
    ($($class:ident = $name:literal => $module:ident :: $permissions:ident,)*) => {
        /// An SELinux object class.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, EnumIter)]
        pub(crate) enum ObjectClass {
            $($class,)*
        }

        /// A permission of any object class.
        ///
        /// Permissions order by class, in [`ObjectClass`]'s declaration order,
        /// then in the order their class defines them.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub(crate) enum Permission {
            $($class($module::$permissions),)*
        }

        impl From<ObjectClass> for Vec<Permission> {
            fn from(class: ObjectClass) -> Vec<Permission> {
                match class {
                    $(
                        ObjectClass::$class => $module::$permissions::iter()
                            .map(Permission::$class)
                            .collect(),
                    )*
                }
            }
        }

        impl Display for ObjectClass {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                match self {
                    $(ObjectClass::$class => f.write_str($name),)*
                }
            }
        }

        impl Permission {
            /// The class this permission belongs to.
            pub(crate) fn class(self) -> ObjectClass {
                match self {
                    $(Permission::$class(_) => ObjectClass::$class,)*
                }
            }

            /// Where this permission comes in the order its class defines
            /// them.
            fn position(self) -> usize {
                match self {
                    $(Permission::$class(permission) => permission as usize,)*
                }
            }
        }

        impl Display for Permission {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                match self {
                    $(Permission::$class(permission) => Display::fmt(permission, f),)*
                }
            }
        }

        $(
            impl From<$module::$permissions> for Permission {
                fn from(permission: $module::$permissions) -> Permission {
                    Permission::$class(permission)
                }
            }

            const _: () = assert!(
                matches!(
                    <$module::$permissions as PermissionSet>::CLASS,
                    ObjectClass::$class
                ),
                concat!(
                    stringify!($permissions),
                    " is not the permission set of ObjectClass::",
                    stringify!($class)
                ),
            );
        )*
    };
}

classes! {
    Security = "security" => security::SecurityPermissions,
    Process = "process" => process::ProcessPermissions,
    Process2 = "process2" => process2::Process2Permissions,
    System = "system" => system::SystemPermissions,
    Capability = "capability" => capability::CapabilityPermissions,
    Filesystem = "filesystem" => filesystem::FilesystemPermissions,
    File = "file" => file::FilePermissions,
    Dir = "dir" => dir::DirPermissions,
    Fd = "fd" => fd::FdPermissions,
    LnkFile = "lnk_file" => lnk_file::LnkFilePermissions,
    ChrFile = "chr_file" => chr_file::ChrFilePermissions,
    BlkFile = "blk_file" => blk_file::BlkFilePermissions,
    SockFile = "sock_file" => sock_file::SockFilePermissions,
    FifoFile = "fifo_file" => fifo_file::FifoFilePermissions,
    Socket = "socket" => socket::SocketPermissions,
    TcpSocket = "tcp_socket" => tcp_socket::TcpSocketPermissions,
    UdpSocket = "udp_socket" => udp_socket::UdpSocketPermissions,
    RawipSocket = "rawip_socket" => rawip_socket::RawipSocketPermissions,
    Node = "node" => node::NodePermissions,
    Netif = "netif" => netif::NetifPermissions,
    NetlinkSocket = "netlink_socket" => netlink_socket::NetlinkSocketPermissions,
    PacketSocket = "packet_socket" => packet_socket::PacketSocketPermissions,
    KeySocket = "key_socket" => key_socket::KeySocketPermissions,
    UnixStreamSocket = "unix_stream_socket" => unix_stream_socket::UnixStreamSocketPermissions,
    UnixDgramSocket = "unix_dgram_socket" => unix_dgram_socket::UnixDgramSocketPermissions,
    Sem = "sem" => sem::SemPermissions,
    Msg = "msg" => msg::MsgPermissions,
    Msgq = "msgq" => msgq::MsgqPermissions,
    Shm = "shm" => shm::ShmPermissions,
    Ipc = "ipc" => ipc::IpcPermissions,
    NetlinkRouteSocket = "netlink_route_socket" => netlink_route_socket::NetlinkRouteSocketPermissions,
    NetlinkTcpdiagSocket = "netlink_tcpdiag_socket" => netlink_tcpdiag_socket::NetlinkTcpdiagSocketPermissions,
    NetlinkNflogSocket = "netlink_nflog_socket" => netlink_nflog_socket::NetlinkNflogSocketPermissions,
    NetlinkXfrmSocket = "netlink_xfrm_socket" => netlink_xfrm_socket::NetlinkXfrmSocketPermissions,
    NetlinkSelinuxSocket = "netlink_selinux_socket" => netlink_selinux_socket::NetlinkSelinuxSocketPermissions,
    NetlinkIscsiSocket = "netlink_iscsi_socket" => netlink_iscsi_socket::NetlinkIscsiSocketPermissions,
    NetlinkAuditSocket = "netlink_audit_socket" => netlink_audit_socket::NetlinkAuditSocketPermissions,
    NetlinkFibLookupSocket = "netlink_fib_lookup_socket" => netlink_fib_lookup_socket::NetlinkFibLookupSocketPermissions,
    NetlinkConnectorSocket = "netlink_connector_socket" => netlink_connector_socket::NetlinkConnectorSocketPermissions,
    NetlinkNetfilterSocket = "netlink_netfilter_socket" => netlink_netfilter_socket::NetlinkNetfilterSocketPermissions,
    NetlinkDnrtSocket = "netlink_dnrt_socket" => netlink_dnrt_socket::NetlinkDnrtSocketPermissions,
    Association = "association" => association::AssociationPermissions,
    NetlinkKobjectUeventSocket = "netlink_kobject_uevent_socket" => netlink_kobject_uevent_socket::NetlinkKobjectUeventSocketPermissions,
    NetlinkGenericSocket = "netlink_generic_socket" => netlink_generic_socket::NetlinkGenericSocketPermissions,
    NetlinkScsitransportSocket = "netlink_scsitransport_socket" => netlink_scsitransport_socket::NetlinkScsitransportSocketPermissions,
    NetlinkRdmaSocket = "netlink_rdma_socket" => netlink_rdma_socket::NetlinkRdmaSocketPermissions,
    NetlinkCryptoSocket = "netlink_crypto_socket" => netlink_crypto_socket::NetlinkCryptoSocketPermissions,
    AppletalkSocket = "appletalk_socket" => appletalk_socket::AppletalkSocketPermissions,
    Packet = "packet" => packet::PacketPermissions,
    Key = "key" => key::KeyPermissions,
    Memprotect = "memprotect" => memprotect::MemprotectPermissions,
    Peer = "peer" => peer::PeerPermissions,
    Capability2 = "capability2" => capability2::Capability2Permissions,
    KernelService = "kernel_service" => kernel_service::KernelServicePermissions,
    TunSocket = "tun_socket" => tun_socket::TunSocketPermissions,
    Binder = "binder" => binder::BinderPermissions,
    CapUserns = "cap_userns" => cap_userns::CapUsernsPermissions,
    Cap2Userns = "cap2_userns" => cap2_userns::Cap2UsernsPermissions,
    SctpSocket = "sctp_socket" => sctp_socket::SctpSocketPermissions,
    IcmpSocket = "icmp_socket" => icmp_socket::IcmpSocketPermissions,
    Ax25Socket = "ax25_socket" => ax25_socket::Ax25SocketPermissions,
    IpxSocket = "ipx_socket" => ipx_socket::IpxSocketPermissions,
    NetromSocket = "netrom_socket" => netrom_socket::NetromSocketPermissions,
    AtmpvcSocket = "atmpvc_socket" => atmpvc_socket::AtmpvcSocketPermissions,
    X25Socket = "x25_socket" => x25_socket::X25SocketPermissions,
    RoseSocket = "rose_socket" => rose_socket::RoseSocketPermissions,
    DecnetSocket = "decnet_socket" => decnet_socket::DecnetSocketPermissions,
    AtmsvcSocket = "atmsvc_socket" => atmsvc_socket::AtmsvcSocketPermissions,
    RdsSocket = "rds_socket" => rds_socket::RdsSocketPermissions,
    IrdaSocket = "irda_socket" => irda_socket::IrdaSocketPermissions,
    PppoxSocket = "pppox_socket" => pppox_socket::PppoxSocketPermissions,
    LlcSocket = "llc_socket" => llc_socket::LlcSocketPermissions,
    CanSocket = "can_socket" => can_socket::CanSocketPermissions,
    TipcSocket = "tipc_socket" => tipc_socket::TipcSocketPermissions,
    BluetoothSocket = "bluetooth_socket" => bluetooth_socket::BluetoothSocketPermissions,
    IucvSocket = "iucv_socket" => iucv_socket::IucvSocketPermissions,
    RxrpcSocket = "rxrpc_socket" => rxrpc_socket::RxrpcSocketPermissions,
    IsdnSocket = "isdn_socket" => isdn_socket::IsdnSocketPermissions,
    PhonetSocket = "phonet_socket" => phonet_socket::PhonetSocketPermissions,
    Ieee802154Socket = "ieee802154_socket" => ieee802154_socket::Ieee802154SocketPermissions,
    CaifSocket = "caif_socket" => caif_socket::CaifSocketPermissions,
    AlgSocket = "alg_socket" => alg_socket::AlgSocketPermissions,
    NfcSocket = "nfc_socket" => nfc_socket::NfcSocketPermissions,
    VsockSocket = "vsock_socket" => vsock_socket::VsockSocketPermissions,
    KcmSocket = "kcm_socket" => kcm_socket::KcmSocketPermissions,
    QipcrtrSocket = "qipcrtr_socket" => qipcrtr_socket::QipcrtrSocketPermissions,
    SmcSocket = "smc_socket" => smc_socket::SmcSocketPermissions,
    InfinibandPkey = "infiniband_pkey" => infiniband_pkey::InfinibandPkeyPermissions,
    InfinibandEndport = "infiniband_endport" => infiniband_endport::InfinibandEndportPermissions,
    Bpf = "bpf" => bpf::BpfPermissions,
    XdpSocket = "xdp_socket" => xdp_socket::XdpSocketPermissions,
    MctpSocket = "mctp_socket" => mctp_socket::MctpSocketPermissions,
    PerfEvent = "perf_event" => perf_event::PerfEventPermissions,
    AnonInode = "anon_inode" => anon_inode::AnonInodePermissions,
    IoUring = "io_uring" => io_uring::IoUringPermissions,
    UserNamespace = "user_namespace" => user_namespace::UserNamespacePermissions,
    MemfdFile = "memfd_file" => memfd_file::MemfdFilePermissions,
}

impl PartialOrd for Permission {
    fn partial_cmp(&self, other: &Permission) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Permission {
    fn cmp(&self, other: &Permission) -> Ordering {
        (self.class(), self.position()).cmp(&(other.class(), other.position()))
    }
}
