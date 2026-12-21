// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Rules shared by every process (`any_p`).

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

/// Rules shared by every process.
pub(super) struct AllProcesses;

impl Entity for AllProcesses {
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
                // Every process may read information about processes,
                // devices and the kernel, its own cgroups, and configuration
                // such as time zone data.
                FileAccess::read(CD::AnyProcessDomain, D::Procfs),
                FileAccess::read(CD::AnyProcessDomain, D::Sysfs),
                FileAccess::read(CD::AnyProcessDomain, D::ProcCmdline),
                FileAccess::read(CD::AnyProcessDomain, D::Cgroup),
                FileAccess::read(CD::AnyProcessDomain, D::Etc),
            ],
            kernel: vec![
                // TODO: `(neverallow any_p security_t (security (load_policy
                // setenforce)))` is not ported: the policy is loaded by the
                // initramfs init and mustn't be modified.
                //
                // Every process may query the policy, and validate
                // transitions against it.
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
