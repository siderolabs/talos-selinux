// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to the node's TPM, for pods that seal secrets to it or attest the
//! node (SPIRE agents, Keylime, attestation and key management services).
//!
//! Everything here is in force only while the [`PodTpm`](Boolean::PodTpm)
//! boolean is on.

use crate::{
    booleans::PolicyBoolean,
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, conditional::Conditional, devices::DeviceAccess},
    },
};

/// Access to the TPM device nodes, behind the [`PodTpm`](Boolean::PodTpm)
/// boolean.
pub(super) struct Tpm;

impl Entity for Tpm {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            conditional: vec![Conditional::when(
                PolicyBoolean::PodTpm,
                EntityPolicy {
                    devices: vec![
                        // TPM commands are written to the node and responses
                        // read back, on either the raw device (tpm*) or the
                        // kernel's resource manager (tpmrm*).
                        DeviceAccess::allow(
                            CD::Pod,
                            D::TpmDevice,
                            [
                                ChrFilePermissions::GetAttr,
                                ChrFilePermissions::Open,
                                ChrFilePermissions::Read,
                                ChrFilePermissions::Write,
                            ],
                        ),
                    ],
                    ..Default::default()
                },
            )],
            ..Default::default()
        }
    }
}
