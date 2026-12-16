// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to the node's TPM, for pods that seal secrets to it or attest the
//! node (SPIRE agents, Keylime, attestation and key management services).
//!
//! Everything here is in force only while the [`PodTpm`](Boolean::PodTpm)
//! boolean is on.

use crate::{
    booleans::Boolean,
    classes::permissions::chr_file::ChrFilePermissions,
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the TPM device nodes, behind the [`PodTpm`](Boolean::PodTpm)
/// boolean.
pub(super) struct Tpm;

impl Entity for Tpm {
    fn statements(&self) -> Vec<ES> {
        vec![ES::boolean_if(
            Boolean::PodTpm,
            // TPM commands are written to the node and responses read back,
            // on either the raw device (tpm*) or the kernel's resource
            // manager (tpmrm*).
            [ES::allow(
                CD::Pod,
                D::TpmDevice,
                [
                    ChrFilePermissions::GetAttr,
                    ChrFilePermissions::Open,
                    ChrFilePermissions::Read,
                    ChrFilePermissions::Write,
                ],
            )],
        )]
    }
}
