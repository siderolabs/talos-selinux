//! Access to the SELinux policy itself.

use crate::{
    classes::permissions::{
        dir::DirPermissions, file::FilePermissions, security::SecurityPermissions,
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{Entity, statement::EntityStatement},
};

/// Access to the SELinux policy itself.
pub(super) struct Selinux;

impl Entity for Selinux {
    fn statements(&self) -> Vec<EntityStatement> {
        vec![
            // The initramfs init and machined set booleans and policy
            // parameters.
            EntityStatement::allow(
                Domain::Initramfs,
                Domain::Security,
                [
                    SecurityPermissions::SetBool,
                    SecurityPermissions::SetSecParam,
                ],
            ),
            EntityStatement::allow(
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
            EntityStatement::allow(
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
            EntityStatement::allow(
                CompositeDomain::AnyProcessDomain,
                Domain::Selinuxfs,
                [
                    FilePermissions::GetAttr,
                    FilePermissions::Open,
                    FilePermissions::Read,
                ],
            ),
            EntityStatement::allow(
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
