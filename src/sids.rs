// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Initial SIDs, and the context each one is labelled with.

use std::fmt::Display;

use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    domains::domain::Domain as D,
    mls::{Level, LevelRange},
    object::PolicyObject,
    rbac::{roles::Role, users::User},
};

use self::SidDefinition as Def;

/// An initial SID: a label the kernel uses before, or apart from, the policy's
/// own labelling rules.
///
/// Some SID numbers are hardcoded by the kernel, and so must be consistent regardless
/// of enum ordering. This explicit ordering ensures that the sidorder statement in
/// CIL is instantiated correctly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, EnumIter)]
#[repr(u32)]
pub(crate) enum Sid {
    /// Kernel threads.
    Kernel = 1,
    /// The SELinux security server.
    Security = 2,
    /// Objects without a valid label.
    Unlabeled = 3,
    /// Filesystems.
    Fs = 4,
    /// Files without a label of their own.
    File = 5,
    /// Unused.
    FileLabels = 6,
    /// Userspace processes started before the policy was loaded.
    Init = 7,
    /// Sockets.
    AnySocket = 8,
    /// Ports no `portcon` covers.
    Port = 9,
    /// Network interfaces no `netifcon` covers.
    Netif = 10,
    /// The peer of unlabelled network traffic.
    Netmsg = 11,
    /// Network nodes no `nodecon` covers.
    Node = 12,
    /// Unused.
    IgmpPacket = 13,
    /// Unused.
    IcmpSocket = 14,
    /// Unused.
    TcpSocket = 15,
    /// Unused.
    SysctlModprobe = 16,
    /// Unused.
    Sysctl = 17,
    /// Unused.
    SysctlFs = 18,
    /// Unused.
    SysctlKernel = 19,
    /// Unused.
    SysctlNet = 20,
    /// Unused.
    SysctlNetUnix = 21,
    /// Unused.
    SysctlVm = 22,
    /// Unused.
    SysctlDev = 23,
    /// Unused.
    Kmod = 24,
    /// Unused.
    Policy = 25,
    /// Unused.
    ScmpPacket = 26,
    /// `/dev/null`, swapped in for file descriptors a process may not inherit
    /// across exec.
    Devnull = 27,
}

impl Sid {
    /// The number the kernel knows this SID by (`SECINITSID_*`).
    pub(crate) const fn number(self) -> u32 {
        self as u32
    }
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
    domain: D,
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
    fn definition(self) -> Def {
        match self {
            Sid::Kernel => Def {
                sid: self,
                user: User::System,
                role: Role::System,
                domain: D::Kernel,
            },
            Sid::Security => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Security,
            },
            Sid::Fs => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Fs,
            },
            Sid::Init => Def {
                sid: self,
                user: User::System,
                role: Role::System,
                domain: D::Initramfs,
            },
            Sid::Port => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Port,
            },
            Sid::Netif => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Netif,
            },
            Sid::Netmsg => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::NetlabelPeer,
            },
            Sid::Node => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Node,
            },
            Sid::Devnull => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::NullDevice,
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
            | Sid::ScmpPacket => Def {
                sid: self,
                user: User::System,
                role: Role::Object,
                domain: D::Unlabeled,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// The `sidorder` numbers SIDs by position, so a gap or a repeat in the
    /// numbers would shift every SID after it.
    #[test]
    fn numbers_run_from_one_without_gaps() {
        let mut numbers: Vec<u32> = Sid::iter().map(Sid::number).collect();
        numbers.sort();

        assert_eq!(numbers, (1..=numbers.len() as u32).collect::<Vec<_>>());
    }

    /// Every SID's definition builds without panicking.
    #[test]
    fn every_sid_builds() {
        for sid in Sid::iter() {
            sid.definition();
        }
    }

    /// Every SID's definition compiles to CIL without panicking.
    #[test]
    fn every_sid_compiles() {
        for sid in Sid::iter() {
            sid.definition().rules();
        }
    }
}
