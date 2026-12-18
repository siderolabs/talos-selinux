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
        let policy = match self {
            ExtensionEntity::Tailscaled => tailscaled::Tailscaled.policy(),
            ExtensionEntity::Cloudflared => cloudflared::Cloudflared.policy(),
            ExtensionEntity::Nebula => nebula::Nebula.policy(),
            ExtensionEntity::Zerotier => zerotier::Zerotier.policy(),
            ExtensionEntity::Netbird => netbird::Netbird.policy(),
            ExtensionEntity::Newt => newt::Newt.policy(),
            ExtensionEntity::Bird => bird::Bird.policy(),
            ExtensionEntity::Lldpd => lldpd::Lldpd.policy(),
            ExtensionEntity::QemuGuestAgent => qemu_guest_agent::QemuGuestAgent.policy(),
            ExtensionEntity::Vmtoolsd => vmtoolsd::Vmtoolsd.policy(),
            ExtensionEntity::MetalAgent => metal_agent::MetalAgent.policy(),
            ExtensionEntity::XenGuestAgent => xen_guest_agent::XenGuestAgent.policy(),
            ExtensionEntity::HypervKvp => hyperv_kvp::HypervKvp.policy(),
            ExtensionEntity::HypervVss => hyperv_vss::HypervVss.policy(),
            ExtensionEntity::Upsmon => upsmon::Upsmon.policy(),
            ExtensionEntity::Iscsid => iscsid::Iscsid.policy(),
            ExtensionEntity::Multipathd => multipathd::Multipathd.policy(),
            ExtensionEntity::Rpcbind => rpcbind::Rpcbind.policy(),
            ExtensionEntity::RpcStatd => rpc_statd::RpcStatd.policy(),
            ExtensionEntity::Cachefilesd => cachefilesd::Cachefilesd.policy(),
            ExtensionEntity::ZfsService => zfs_service::ZfsService.policy(),
            ExtensionEntity::NvidiaPersistenced => nvidia_persistenced::NvidiaPersistenced.policy(),
            ExtensionEntity::NvidiaFabricmanager => {
                nvidia_fabricmanager::NvidiaFabricmanager.policy()
            }
            ExtensionEntity::SociSnapshotter => soci_snapshotter::SociSnapshotter.policy(),
            ExtensionEntity::StargzSnapshotter => stargz_snapshotter::StargzSnapshotter.policy(),
            ExtensionEntity::Virtlogd => virtlogd::Virtlogd.policy(),
            ExtensionEntity::Virtlockd => virtlockd::Virtlockd.policy(),
            ExtensionEntity::Virtqemud => virtqemud::Virtqemud.policy(),
            ExtensionEntity::Virtstoraged => virtstoraged::Virtstoraged.policy(),
            ExtensionEntity::NfsServer => nfs_server::NfsServer.policy(),
        };

        Def {
            entity: self,
            statements: policy.statements(),
        }
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    /// Every extension service's definition builds without panicking.
    #[test]
    fn every_extension_builds() {
        for entity in ExtensionEntity::iter() {
            entity.definition();
        }
    }

    /// Every extension service's definition compiles to CIL without
    /// panicking.
    #[test]
    fn every_extension_compiles() {
        for entity in ExtensionEntity::iter() {
            entity.definition().rules();
        }
    }
}
