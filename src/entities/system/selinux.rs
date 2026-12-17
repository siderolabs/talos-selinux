// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Access to the SELinux policy itself.

use crate::{
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, security::SecurityPermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{EntityPolicy, files::FileAccess, kernel::KernelAccess},
    },
};

/// Access to the SELinux policy itself.
pub(super) struct Selinux;

impl Entity for Selinux {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // Every process may read selinuxfs (subset: file, dir).
                FileAccess::allow(
                    CD::AnyProcessDomain,
                    D::Selinuxfs,
                    [
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                    ],
                ),
                FileAccess::allow(
                    CD::AnyProcessDomain,
                    D::Selinuxfs,
                    [
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Search,
                    ],
                ),
            ],
            kernel: vec![
                // The initramfs init and machined set booleans and policy
                // parameters.
                KernelAccess::allow(
                    D::Initramfs,
                    D::Security,
                    [
                        SecurityPermissions::SetBool,
                        SecurityPermissions::SetSecParam,
                    ],
                ),
                KernelAccess::allow(
                    D::Init,
                    D::Security,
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
                KernelAccess::allow(
                    CD::AnyProcessDomain,
                    D::Security,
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
            ],
            ..Default::default()
        }
    }
}
