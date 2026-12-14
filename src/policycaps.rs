// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Policy capabilities: kernel behaviours a policy opts into.

use std::fmt::Display;

use strum::EnumIter;

/// A policy capability.
///
/// Each one switches the kernel to a newer behaviour that a policy has to be
/// written for, so the kernel leaves it off unless the policy declares it.
/// They mirror the kernel's `security/selinux/include/policycap_names.h`, in
/// the same order. The `Display` impl yields the name exactly as it appears in
/// CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, EnumIter)]
pub(crate) enum PolicyCapability {
    /// Check network traffic against the peer's label (`peer` class, and
    /// `netif`/`node` `ingress`/`egress`) instead of the older per-packet
    /// socket checks.
    NetworkPeerControls,
    /// Check the `open` permission when files are opened, apart from `read`
    /// and `write`.
    OpenPerms,
    /// Give each socket address family its own class (`sctp_socket`,
    /// `bluetooth_socket` and so on) instead of lumping them into `socket`,
    /// and split `icmp_socket` from `rawip_socket`.
    ExtendedSocketClass,
    /// Always run the `packet` and `peer` checks, even when no labelling
    /// (SECMARK, NetLabel, labelled IPsec) is configured.
    AlwaysCheckNetwork,
    /// Let cgroup and cgroup2 files be labelled from userspace through
    /// `security.selinux`, which container runtimes rely on.
    CgroupSeclabel,
    /// Allow domain transitions under `no_new_privs` or on a `nosuid` mount
    /// when granted `process2` `nnp_transition` or `nosuid_transition`,
    /// instead of requiring the new domain to be bounded by the old one.
    NnpNosuidTransition,
    /// Label symlinks on `genfscon` filesystems by their path like any other
    /// file, instead of giving them the filesystem's root label.
    GenfsSeclabelSymlinks,
    /// Let `FIOCLEX` and `FIONCLEX` through without an `ioctl` check: they
    /// only flip close-on-exec, which `fcntl(2)` can do unchecked.
    IoctlSkipCloexec,
    /// Take the context of the first userspace process from the `init`
    /// initial SID instead of the `kernel` one.
    UserspaceInitialContext,
    /// Check netlink messages by message type through extended permissions
    /// (`nlmsg`), instead of the coarse `nlmsg_read`/`nlmsg_write`.
    NetlinkXperm,
    /// Let `netifcon` interface names end in a `*` wildcard.
    NetifWildcard,
    /// Let `genfscon` paths contain `*` wildcards, instead of matching by
    /// prefix only.
    GenfsSeclabelWildcard,
    /// Let functionfs files be labelled from userspace through
    /// `security.selinux`.
    FunctionfsSeclabel,
    /// Give `memfd_create(2)` files the `memfd_file` class, and a type
    /// transition of their own, instead of treating them as tmpfs files.
    MemfdClass,
    /// Check the delegation of BPF privileges through BPF tokens (the `bpf`
    /// class's token permissions).
    BpfTokenPerms,
}

impl Display for PolicyCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyCapability::NetworkPeerControls => write!(f, "network_peer_controls"),
            PolicyCapability::OpenPerms => write!(f, "open_perms"),
            PolicyCapability::ExtendedSocketClass => write!(f, "extended_socket_class"),
            PolicyCapability::AlwaysCheckNetwork => write!(f, "always_check_network"),
            PolicyCapability::CgroupSeclabel => write!(f, "cgroup_seclabel"),
            PolicyCapability::NnpNosuidTransition => write!(f, "nnp_nosuid_transition"),
            PolicyCapability::GenfsSeclabelSymlinks => write!(f, "genfs_seclabel_symlinks"),
            PolicyCapability::IoctlSkipCloexec => write!(f, "ioctl_skip_cloexec"),
            PolicyCapability::UserspaceInitialContext => write!(f, "userspace_initial_context"),
            PolicyCapability::NetlinkXperm => write!(f, "netlink_xperm"),
            PolicyCapability::NetifWildcard => write!(f, "netif_wildcard"),
            PolicyCapability::GenfsSeclabelWildcard => write!(f, "genfs_seclabel_wildcard"),
            PolicyCapability::FunctionfsSeclabel => write!(f, "functionfs_seclabel"),
            PolicyCapability::MemfdClass => write!(f, "memfd_class"),
            PolicyCapability::BpfTokenPerms => write!(f, "bpf_token_perms"),
        }
    }
}
