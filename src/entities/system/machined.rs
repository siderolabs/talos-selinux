// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! machined, PID 1.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        composites::CompositePermission,
        permissions::{
            dir::DirPermissions, file::FilePermissions, filesystem::FilesystemPermissions,
            process::ProcessPermissions, unix_stream_socket::UnixStreamSocketPermissions,
        },
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::{
        Entity,
        statement::{EntityStatement as ES, ExecInto},
    },
};

/// machined, PID 1.
pub(super) struct Machined;

impl Entity for Machined {
    fn statements(&self) -> Vec<ES> {
        [
            // Run udevadm and host binaries in machined's own domain.
            ES::exec(Domain::Init, Domain::UdevExec, ExecInto::Own),
            ES::exec(Domain::Init, Domain::BinExec, ExecInto::Own),
            // Start the services, each in the domain machined asks for.
            // Several of them share an executable, and machined runs udevadm
            // in its own domain, so no type transition can pick the domain.
            [
                (Domain::UdevExec, Domain::Udev),
                (Domain::InitExec, Domain::Dashboard),
                (Domain::InitExec, Domain::Sandboxd),
                (Domain::ContainerdExec, Domain::SystemContainerd),
                (Domain::ContainerdExec, Domain::PodCRIContainerd),
            ]
            .into_iter()
            .flat_map(|(executable, domain)| {
                ES::exec(Domain::Init, executable, ExecInto::Requested(domain))
            })
            .collect(),
            // Run modprobe to load modules. That modprobe runs in udev_t,
            // which has the module permissions.
            ES::exec(
                Domain::Init,
                Domain::ModprobeExec,
                ExecInto::Auto(Domain::Udev),
            ),
            vec![
                // Full control of udevd and that modprobe.
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::Udev),
                    ProcessPermissions::iter(),
                ),
                // udevadm talks to udevd over its control socket.
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::Udev),
                    [UnixStreamSocketPermissions::ConnectTo],
                ),
                // TODO: `(typetransition init_t run_t dir "mdadm"
                // mdadm_run_t)`, which labels the /run/mdadm that mdmonitor
                // creates, needs named transitions.
                //
                // mdmonitor manages /run/mdadm, and the map, lock and
                // temporary files in it.
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::MdadmRun),
                    [
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Search,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::Write,
                        DirPermissions::AddName,
                        DirPermissions::RemoveName,
                    ],
                ),
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::MdadmRun),
                    [
                        FilePermissions::Create,
                        FilePermissions::Read,
                        FilePermissions::Write,
                        FilePermissions::Open,
                        FilePermissions::GetAttr,
                        FilePermissions::Lock,
                        FilePermissions::Rename,
                        FilePermissions::Unlink,
                    ],
                ),
                // Talos grants the next rules through the `any_f` file
                // attribute, which k8s_conf_t is in. They stand in for it
                // until file attributes are modelled.
                //
                // Mount the /etc/kubernetes tmpfs with the k8s_conf_t label,
                // and unmount it (subset: filesystem).
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::K8sConf),
                    [
                        FilesystemPermissions::Mount,
                        FilesystemPermissions::Unmount,
                        FilesystemPermissions::GetAttr,
                        FilesystemPermissions::RelabelTo,
                    ],
                ),
                // Write the kubelet's configuration, PKI and static pod
                // manifests under /etc/kubernetes (subset: dir, file).
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::K8sConf),
                    [
                        DirPermissions::AddName,
                        DirPermissions::Create,
                        DirPermissions::GetAttr,
                        DirPermissions::Open,
                        DirPermissions::Read,
                        DirPermissions::RemoveName,
                        DirPermissions::Rmdir,
                        DirPermissions::Search,
                        DirPermissions::SetAttr,
                        DirPermissions::Write,
                    ],
                ),
                ES::allow(
                    Domain::Init,
                    Target::Domain(Domain::K8sConf),
                    [
                        FilePermissions::Create,
                        FilePermissions::GetAttr,
                        FilePermissions::Open,
                        FilePermissions::Read,
                        FilePermissions::Rename,
                        FilePermissions::SetAttr,
                        FilePermissions::Unlink,
                        FilePermissions::Write,
                    ],
                ),
            ],
            // Signal every process.
            ES::allow_composite(
                Domain::Init,
                CompositeDomain::AnyProcessDomain,
                CompositePermission::Signal,
            ),
        ]
        .concat()
    }
}
