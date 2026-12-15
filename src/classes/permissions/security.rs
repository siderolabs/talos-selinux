// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

use strum::EnumIter;

use crate::classes::{ObjectClass, PermissionSet};

/// Permissions of the `security` object class.
///
/// Covers the SELinux security server itself, reached through selinuxfs (`/sys/fs/selinux`). The
/// target is the `security` initial SID. Loading policy, switching enforcing mode, setting
/// booleans, and asking the kernel to compute access decisions or validate contexts all fall here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SecurityPermissions {
    /// Ask the kernel for an access decision via `/sys/fs/selinux/access` (`security_compute_av(3)`).
    ComputeAv,
    /// Compute a new object's context via `/sys/fs/selinux/create` (`security_compute_create(3)`).
    ComputeCreate,
    /// Compute a polyinstantiation member context via `/sys/fs/selinux/member`.
    ComputeMember,
    /// Check that a context is valid via `/sys/fs/selinux/context` (`security_check_context(3)`).
    CheckContext,
    /// Load a new SELinux policy via `/sys/fs/selinux/load`.
    LoadPolicy,
    /// Compute a relabel context via `/sys/fs/selinux/relabel` (`security_compute_relabel(3)`).
    ComputeRelabel,
    /// Compute the contexts a user can reach via `/sys/fs/selinux/user` (deprecated).
    ComputeUser,
    /// Switch between enforcing and permissive mode via `/sys/fs/selinux/enforce`.
    SetEnforce,
    /// Commit pending boolean changes via `/sys/fs/selinux/commit_pending_bools`.
    SetBool,
    /// Change AVC tuning parameters via `/sys/fs/selinux/avc/cache_threshold`.
    SetSecParam,
    /// Change the `checkreqprot` setting via `/sys/fs/selinux/checkreqprot`.
    SetCheckReqProt,
    /// Read the loaded policy via `/sys/fs/selinux/policy`.
    ReadPolicy,
    /// Check a relabel against `validatetrans` constraints via `/sys/fs/selinux/validatetrans`.
    ValidateTrans,
}

impl Display for SecurityPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityPermissions::ComputeAv => write!(f, "compute_av"),
            SecurityPermissions::ComputeCreate => write!(f, "compute_create"),
            SecurityPermissions::ComputeMember => write!(f, "compute_member"),
            SecurityPermissions::CheckContext => write!(f, "check_context"),
            SecurityPermissions::LoadPolicy => write!(f, "load_policy"),
            SecurityPermissions::ComputeRelabel => write!(f, "compute_relabel"),
            SecurityPermissions::ComputeUser => write!(f, "compute_user"),
            SecurityPermissions::SetEnforce => write!(f, "setenforce"),
            SecurityPermissions::SetBool => write!(f, "setbool"),
            SecurityPermissions::SetSecParam => write!(f, "setsecparam"),
            SecurityPermissions::SetCheckReqProt => write!(f, "setcheckreqprot"),
            SecurityPermissions::ReadPolicy => write!(f, "read_policy"),
            SecurityPermissions::ValidateTrans => write!(f, "validate_trans"),
        }
    }
}

impl PermissionSet for SecurityPermissions {
    const CLASS: ObjectClass = ObjectClass::Security;
}
