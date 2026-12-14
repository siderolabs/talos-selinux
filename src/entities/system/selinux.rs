// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to the SELinux policy itself.

use crate::{
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, security::SecurityPermissions,
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement as ES},
};

/// Access to the SELinux policy itself.
pub(super) struct Selinux;

impl Entity for Selinux {
    fn statements(&self) -> Vec<ES> {
        vec![
            // The initramfs init and machined set booleans and policy
            // parameters.
            ES::allow(
                Domain::Initramfs,
                Domain::Security,
                [
                    SecurityPermissions::SetBool,
                    SecurityPermissions::SetSecParam,
                ],
            ),
            ES::allow(
                Domain::Init,
                Domain::Security,
                [
                    SecurityPermissions::SetBool,
                    SecurityPermissions::SetSecParam,
                ],
            ),
            // TODO: `(neverallow any_p security_t (security (load_policy
            // setenforce)))` is not ported: the policy is loaded by the
            // initramfs init and mustn't be modified.
            //
            // Every process may query the policy.
            ES::allow(
                CompositeDomain::AnyProcessDomain,
                Domain::Security,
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
            // Every process may read selinuxfs (subset: file, dir).
            ES::allow(
                CompositeDomain::AnyProcessDomain,
                Domain::Selinuxfs,
                [
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                ],
            ),
            ES::allow(
                CompositeDomain::AnyProcessDomain,
                Domain::Selinuxfs,
                [
                    DirPermissions::GetAttr,
                    DirPermissions::Open,
                    DirPermissions::Read,
                    DirPermissions::Search,
                ],
            ),
        ]
    }
}
