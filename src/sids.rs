//! Initial SIDs, and the context each one is labelled with.

use std::fmt::Display;

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain,
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

/// An initial SID: a label the kernel uses before, or apart from, the policy's
/// own labelling rules.
///
/// The context each one is labelled with is declared in [`Sid::definition`].
/// The kernel numbers initial SIDs by position, so the variants are declared in
/// the kernel's order: `Ord` follows declaration order, and the `sidorder` is
/// generated from it. Several are no longer used by the kernel, but every one
/// must still be declared for the numbering to line up.
///
/// The `Display` impl yields the SID name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, EnumIter)]
pub(crate) enum Sid {
    /// Kernel threads.
    Kernel,
    /// The SELinux security server.
    Security,
    /// Objects without a valid label.
    Unlabeled,
    /// Filesystems.
    Fs,
    /// Files without a label of their own.
    File,
    /// Unused.
    FileLabels,
    /// Userspace processes started before the policy was loaded.
    Init,
    /// Sockets.
    AnySocket,
    /// Ports no `portcon` covers.
    Port,
    /// Network interfaces no `netifcon` covers.
    Netif,
    /// The peer of unlabelled network traffic.
    Netmsg,
    /// Network nodes no `nodecon` covers.
    Node,
    /// Unused.
    IgmpPacket,
    /// Unused.
    IcmpSocket,
    /// Unused.
    TcpSocket,
    /// Unused.
    SysctlModprobe,
    /// Unused.
    Sysctl,
    /// Unused.
    SysctlFs,
    /// Unused.
    SysctlKernel,
    /// Unused.
    SysctlNet,
    /// Unused.
    SysctlNetUnix,
    /// Unused.
    SysctlVm,
    /// Unused.
    SysctlDev,
    /// Unused.
    Kmod,
    /// Unused.
    Policy,
    /// Unused.
    ScmpPacket,
    /// `/dev/null`, swapped in for file descriptors a process may not inherit
    /// across exec.
    Devnull,
}

impl Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Sid::Kernel => write!(f, "kernel"),
            Sid::Security => write!(f, "security"),
            Sid::Unlabeled => write!(f, "unlabeled"),
            Sid::Fs => write!(f, "fs"),
            Sid::File => write!(f, "file"),
            Sid::FileLabels => write!(f, "file_labels"),
            Sid::Init => write!(f, "init"),
            Sid::AnySocket => write!(f, "any_socket"),
            Sid::Port => write!(f, "port"),
            Sid::Netif => write!(f, "netif"),
            Sid::Netmsg => write!(f, "netmsg"),
            Sid::Node => write!(f, "node"),
            Sid::IgmpPacket => write!(f, "igmp_packet"),
            Sid::IcmpSocket => write!(f, "icmp_socket"),
            Sid::TcpSocket => write!(f, "tcp_socket"),
            Sid::SysctlModprobe => write!(f, "sysctl_modprobe"),
            Sid::Sysctl => write!(f, "sysctl"),
            Sid::SysctlFs => write!(f, "sysctl_fs"),
            Sid::SysctlKernel => write!(f, "sysctl_kernel"),
            Sid::SysctlNet => write!(f, "sysctl_net"),
            Sid::SysctlNetUnix => write!(f, "sysctl_net_unix"),
            Sid::SysctlVm => write!(f, "sysctl_vm"),
            Sid::SysctlDev => write!(f, "sysctl_dev"),
            Sid::Kmod => write!(f, "kmod"),
            Sid::Policy => write!(f, "policy"),
            Sid::ScmpPacket => write!(f, "scmp_packet"),
            Sid::Devnull => write!(f, "devnull"),
        }
    }
}

/// The context an initial SID is labelled with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SidDefinition {
    sid: Sid,
    user: User,
    role: Role,
    domain: Domain,
}

impl SidDefinition {
    /// The SID this definition belongs to.
    pub(crate) fn sid(&self) -> Sid {
        self.sid
    }
}

impl CompileCILRules for SidDefinition {
    /// The statements that declare this SID and its context.
    fn rules(&self) -> Vec<CILStatement> {
        vec![
            CILStatement::Sid { sid: self.sid },
            CILStatement::SidContext {
                sid: self.sid,
                user: self.user,
                role: self.role,
                domain: self.domain,
                range: LevelRange::single(Level::SystemLow),
            },
        ]
    }
}

impl PolicyObject for Sid {
    type Definition = SidDefinition;

    /// The context this SID is labelled with.
    fn definition(self) -> SidDefinition {
        match self {
            Sid::Kernel => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::System,
                domain: Domain::Kernel,
            },
            Sid::Security => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Security,
            },
            Sid::Fs => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Fs,
            },
            Sid::Init => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::System,
                domain: Domain::Initramfs,
            },
            Sid::Port => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Port,
            },
            Sid::Netif => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Netif,
            },
            Sid::Netmsg => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::NetlabelPeer,
            },
            Sid::Node => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Node,
            },
            Sid::Devnull => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::NullDevice,
            },
            Sid::Unlabeled
            | Sid::File
            | Sid::FileLabels
            | Sid::AnySocket
            | Sid::IgmpPacket
            | Sid::IcmpSocket
            | Sid::TcpSocket
            | Sid::SysctlModprobe
            | Sid::Sysctl
            | Sid::SysctlFs
            | Sid::SysctlKernel
            | Sid::SysctlNet
            | Sid::SysctlNetUnix
            | Sid::SysctlVm
            | Sid::SysctlDev
            | Sid::Kmod
            | Sid::Policy
            | Sid::ScmpPacket => SidDefinition {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: Domain::Unlabeled,
            },
        }
    }
}
