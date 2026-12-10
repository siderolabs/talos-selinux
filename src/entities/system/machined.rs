//! machined, PID 1.

use strum::IntoEnumIterator;

use crate::{
    cil::Target,
    classes::{
        dir::DirPermissions, file::FilePermissions, filesystem::FilesystemPermissions,
        process::ProcessPermissions, unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::domain::Domain,
    entities::{Entity, statement::EntityStatement},
};

/// machined, PID 1.
pub(super) struct Machined;

impl Entity for Machined {
    fn statements(&self) -> Vec<EntityStatement> {
        let mut statements = vec![
            // Run udevadm in machined's own domain.
            EntityStatement::allow(
                Domain::Init,
                Target::Domain(Domain::UdevExec),
                [FilePermissions::ExecuteNoTrans],
            ),
            // udevadm talks to udevd over its control socket.
            EntityStatement::allow(
                Domain::Init,
                Target::Domain(Domain::Udev),
                [UnixStreamSocketPermissions::ConnectTo],
            ),
        ];
        // Start the services, each in the domain machined asks for. Several
        // of them share an executable, and machined runs udevadm in its own
        // domain, so no type transition can pick the domain.
        statements.push(EntityStatement::allow(
            Domain::Init,
            Target::SelfDomain,
            [ProcessPermissions::SetExec],
        ));
        for (executable, domain) in [
            (Domain::UdevExec, Domain::Udev),
            (Domain::InitExec, Domain::Dashboard),
            (Domain::InitExec, Domain::Sandboxd),
            (Domain::ContainerdExec, Domain::SysContainerd),
            (Domain::ContainerdExec, Domain::PodContainerd),
        ] {
            statements.extend(EntityStatement::exec_labeled_transition(
                Domain::Init,
                executable,
                domain,
            ));
        }
        // Run modprobe to load modules. That modprobe runs in udev_t, which
        // has the module permissions.
        statements.extend(EntityStatement::exec_transition(
            Domain::Init,
            Domain::ModprobeExec,
            Domain::Udev,
        ));
        statements.extend([
            // Full control of that modprobe.
            EntityStatement::allow(
                Domain::Init,
                Target::Domain(Domain::Udev),
                ProcessPermissions::iter(),
            ),
            // TODO: `(typetransition init_t run_t dir "mdadm"
            // mdadm_run_t)`, which labels the /run/mdadm that mdmonitor
            // creates, needs named transitions.
            //
            // mdmonitor manages /run/mdadm, and the map, lock and
            // temporary files in it.
            EntityStatement::allow(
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
            EntityStatement::allow(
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
            EntityStatement::allow(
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
            EntityStatement::allow(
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
            EntityStatement::allow(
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
        ]);

        statements
    }
}
