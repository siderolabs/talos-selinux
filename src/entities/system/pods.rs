// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Kubernetes pods.
//!
//! What every pod may do is in the `AllPods` composite entity. This holds
//! the container files, and what a privileged pod (the Talos policy's
//! `pod_privileged_domain`) gets on top.

use crate::{
    cil::Target,
    classes::{ObjectClass, permissions::system::SystemPermissions},
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, create::Create, files::FileAccess, filesystem::FilesystemAccess,
            kernel::KernelAccess,
        },
    },
};

/// Kubernetes pods.
pub(super) struct Pods;

impl Entity for Pods {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            files: vec![
                // TODO: privileged pods read every file type but the
                // protected ones, system sockets and unlabeled_t
                // (`privileged_readable_f`), which needs file attributes.
                //
                // Privileged pods read every process's /proc entries
                // (`fs_classes (ro)`, subset: dir, file, lnk_file)...
                FileAccess::read(D::PodPrivileged, CD::AnyProcessDomain),
                // ...and manage /run (`fs_classes (rw)`, subset: dir, file).
                FileAccess::manage(D::PodPrivileged, D::Run),
            ],
            create: vec![
                // /run/cilium and the like, which privileged pods create,
                // are pod_containerd_run_t. Talos sets the transition up for
                // every pod domain, but only privileged pods may write to
                // /run.
                Create::auto(
                    D::PodPrivileged,
                    D::Run,
                    [
                        ObjectClass::File,
                        ObjectClass::Dir,
                        ObjectClass::LnkFile,
                        ObjectClass::ChrFile,
                        ObjectClass::BlkFile,
                        ObjectClass::FifoFile,
                    ],
                    D::PodContainerdRun,
                ),
            ],
            filesystem: vec![
                // Container files may be on a filesystem mounted with
                // context=pod_file_t, or on tmpfs.
                FilesystemAccess::associate(D::PodFile, Target::SelfDomain),
                FilesystemAccess::associate(D::PodFile, D::Tmpfs),
            ],
            kernel: vec![
                // semctl(IPC_INFO), from lvm in privileged pods.
                KernelAccess::allow(D::PodPrivileged, D::Kernel, [SystemPermissions::IpcInfo]),
            ],
            ..Default::default()
        }
    }
}
