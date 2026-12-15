// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Services shipped by Talos system extensions.
//!
//! Each one's statements are in a module of their own.

use serde::{Deserialize, Serialize};
use strum::EnumIter;

use crate::{
    cil::{CILStatement, CompileCILRules},
    entities::{Entity, statement::EntityStatement as ES},
    object::PolicyObject,
};

use self::ExtensionEntityDefinition as Def;

mod bird;
mod cachefilesd;
mod cloudflared;
mod hyperv_kvp;
mod hyperv_vss;
mod iscsid;
mod lldpd;
mod metal_agent;
mod multipathd;
mod nebula;
mod netbird;
mod newt;
mod nfs_server;
mod nvidia_fabricmanager;
mod nvidia_persistenced;
mod qemu_guest_agent;
mod rpc_statd;
mod rpcbind;
mod soci_snapshotter;
mod stargz_snapshotter;
mod tailscaled;
mod upsmon;
mod virtlockd;
mod virtlogd;
mod virtqemud;
mod virtstoraged;
mod vmtoolsd;
mod xen_guest_agent;
mod zerotier;
mod zfs_service;

/// A service shipped by a system extension.
///
/// The statements each one contributes are declared in its own module.
///
/// In a config manifest, each is named by its variant in kebab-case, such as
/// `qemu-guest-agent`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, EnumIter, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExtensionEntity {
    /// tailscaled, from the `tailscale` extension.
    Tailscaled,
    /// cloudflared, from the `cloudflared` extension.
    Cloudflared,
    /// nebula, from the `nebula` extension.
    Nebula,
    /// zerotier-one, from the `zerotier` extension.
    Zerotier,
    /// netbird, from the `netbird` extension.
    Netbird,
    /// newt, from the `newt` extension.
    Newt,
    /// bird, from the `bird2` extension.
    Bird,
    /// lldpd, from the `lldpd` extension.
    Lldpd,
    /// qemu-ga, from the `qemu-guest-agent` extension.
    QemuGuestAgent,
    /// talos-vmtoolsd, from the `vmtoolsd-guest-agent` extension.
    Vmtoolsd,
    /// talos-metal-agent, from the `metal-agent` extension.
    MetalAgent,
    /// xen-guest-agent, from the `xen-guest-agent` extension.
    XenGuestAgent,
    /// hv_kvp_daemon, from the `hyperv-guest-agent` extension.
    HypervKvp,
    /// hv_vss_daemon, from the `hyperv-guest-agent` extension.
    HypervVss,
    /// upsmon, from the `nut-client` extension.
    Upsmon,
    /// iscsid, from the `iscsi-tools` extension.
    Iscsid,
    /// multipathd, from the `multipath-tools` extension.
    Multipathd,
    /// rpcbind, from the `nfs-utils` extension.
    Rpcbind,
    /// rpc.statd, from the `nfs-utils` extension.
    RpcStatd,
    /// cachefilesd, from the `cachefilesd` extension.
    Cachefilesd,
    /// zfs-service, from the `zfs` extension.
    ZfsService,
    /// nvidia-persistenced, from the `nvidia-container-toolkit` extension.
    NvidiaPersistenced,
    /// nvidia-fabricmanager, from the `nvidia-fabricmanager` extension.
    NvidiaFabricmanager,
    /// soci-snapshotter-grpc, from the `soci-snapshotter` extension.
    SociSnapshotter,
    /// containerd-stargz-grpc, from the `stargz-snapshotter` extension.
    StargzSnapshotter,
    /// virtlogd, from the `libvirtd` extension.
    Virtlogd,
    /// virtlockd, from the `libvirtd` extension.
    Virtlockd,
    /// virtqemud, from the `libvirtd` extension.
    Virtqemud,
    /// virtstoraged, from the `libvirtd` extension.
    Virtstoraged,
    /// nfs-server, from the `nfs-server` extension.
    NfsServer,
}

/// The statements an extension service contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtensionEntityDefinition {
    entity: ExtensionEntity,
    statements: Vec<ES>,
}

impl CompileCILRules for ExtensionEntityDefinition {
    /// The statements this extension service contributes.
    fn rules(&self) -> Vec<CILStatement> {
        self.statements
            .iter()
            .flat_map(CompileCILRules::rules)
            .collect()
    }
}

impl PolicyObject for ExtensionEntity {
    type Definition = ExtensionEntityDefinition;

    /// The statements this extension service contributes.
    fn definition(self) -> Def {
        let statements = match self {
            ExtensionEntity::Tailscaled => tailscaled::Tailscaled.statements(),
            ExtensionEntity::Cloudflared => cloudflared::Cloudflared.statements(),
            ExtensionEntity::Nebula => nebula::Nebula.statements(),
            ExtensionEntity::Zerotier => zerotier::Zerotier.statements(),
            ExtensionEntity::Netbird => netbird::Netbird.statements(),
            ExtensionEntity::Newt => newt::Newt.statements(),
            ExtensionEntity::Bird => bird::Bird.statements(),
            ExtensionEntity::Lldpd => lldpd::Lldpd.statements(),
            ExtensionEntity::QemuGuestAgent => qemu_guest_agent::QemuGuestAgent.statements(),
            ExtensionEntity::Vmtoolsd => vmtoolsd::Vmtoolsd.statements(),
            ExtensionEntity::MetalAgent => metal_agent::MetalAgent.statements(),
            ExtensionEntity::XenGuestAgent => xen_guest_agent::XenGuestAgent.statements(),
            ExtensionEntity::HypervKvp => hyperv_kvp::HypervKvp.statements(),
            ExtensionEntity::HypervVss => hyperv_vss::HypervVss.statements(),
            ExtensionEntity::Upsmon => upsmon::Upsmon.statements(),
            ExtensionEntity::Iscsid => iscsid::Iscsid.statements(),
            ExtensionEntity::Multipathd => multipathd::Multipathd.statements(),
            ExtensionEntity::Rpcbind => rpcbind::Rpcbind.statements(),
            ExtensionEntity::RpcStatd => rpc_statd::RpcStatd.statements(),
            ExtensionEntity::Cachefilesd => cachefilesd::Cachefilesd.statements(),
            ExtensionEntity::ZfsService => zfs_service::ZfsService.statements(),
            ExtensionEntity::NvidiaPersistenced => {
                nvidia_persistenced::NvidiaPersistenced.statements()
            }
            ExtensionEntity::NvidiaFabricmanager => {
                nvidia_fabricmanager::NvidiaFabricmanager.statements()
            }
            ExtensionEntity::SociSnapshotter => soci_snapshotter::SociSnapshotter.statements(),
            ExtensionEntity::StargzSnapshotter => {
                stargz_snapshotter::StargzSnapshotter.statements()
            }
            ExtensionEntity::Virtlogd => virtlogd::Virtlogd.statements(),
            ExtensionEntity::Virtlockd => virtlockd::Virtlockd.statements(),
            ExtensionEntity::Virtqemud => virtqemud::Virtqemud.statements(),
            ExtensionEntity::Virtstoraged => virtstoraged::Virtstoraged.statements(),
            ExtensionEntity::NfsServer => nfs_server::NfsServer.statements(),
        };

        Def {
            entity: self,
            statements,
        }
    }
}
