//! The services that ship with Talos.

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules, Target},
    classes::{
        blk_file::BlkFilePermissions, cap_userns::CapUsernsPermissions,
        capability::CapabilityPermissions, chr_file::ChrFilePermissions, dir::DirPermissions,
        fd::FdPermissions, file::FilePermissions, filesystem::FilesystemPermissions,
        key::KeyPermissions, lnk_file::LnkFilePermissions, process::ProcessPermissions,
        process2::Process2Permissions, sem::SemPermissions, sock_file::SockFilePermissions,
        system::SystemPermissions, unix_stream_socket::UnixStreamSocketPermissions,
    },
    domains::{composites::CompositeDomain, domain::Domain},
    entities::statement::EntityStatement,
};

/// A service that ships with Talos.
///
/// The statements each one contributes are declared in [`SystemEntity::definition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub(crate) enum SystemEntity {
    /// The kernel.
    Kernel,
    /// machined, PID 1.
    Machined,
    /// udevd.
    Udev,
    /// The system containerd.
    SystemContainerd,
    /// apid, trustd, the installer and the debug container.
    SystemContainers,
    /// The CRI containerd, etcd and the Kubernetes control plane files.
    Cri,
    /// The kubelet.
    Kubelet,
    /// Kubernetes pods.
    Pods,
    /// `ContainerConfig` containers.
    TalosContainers,
    /// The console dashboard.
    Dashboard,
    /// The sandbox namespace launcher.
    Sandboxd,
    /// Kernel usermode helpers.
    UsermodeHelper,
    /// libvirt/qemu virtual machines.
    Virt,
    /// Access to the SELinux policy itself.
    Selinux,
}

/// The statements a system service contributes to the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemEntityDefinition {
    entity: SystemEntity,
    statements: Vec<EntityStatement>,
}

impl SystemEntityDefinition {
    /// The service this definition belongs to.
    pub(crate) fn entity(&self) -> SystemEntity {
        self.entity
    }
}

impl CompileCILRules for SystemEntityDefinition {
    /// The statements this service contributes.
    fn rules(&self) -> Vec<CILStatement> {
        self.statements
            .iter()
            .flat_map(CompileCILRules::rules)
            .collect()
    }
}

impl SystemEntity {
    /// The statements this service contributes.
    pub(crate) fn definition(self) -> SystemEntityDefinition {
        // Where Talos grants a classmap (`fs_classes`), these grant a subset of
        // its permissions, on the classes noted, until classmaps are modelled.
        match self {
            SystemEntity::Kernel => SystemEntityDefinition {
                entity: self,
                statements: vec![
                    // Run modprobe to load modules on demand.
                    EntityStatement::allow(
                        Domain::Kernel,
                        Target::Domain(Domain::ModprobeExec),
                        [FilePermissions::Execute],
                    ),
                    // Full control of that modprobe, including the transition
                    // into udev_t, which has the module permissions.
                    EntityStatement::allow(
                        Domain::Kernel,
                        Target::Domain(Domain::Udev),
                        ProcessPermissions::iter(),
                    ),
                    // modprobe is on the NOSUID rootfs squashfs, and kernel_t isn't
                    // a service, so it doesn't get this from the service rules.
                    EntityStatement::allow(
                        Domain::Kernel,
                        Target::Domain(Domain::Udev),
                        [Process2Permissions::NoSuidTransition],
                    ),
                    // Load modules, and request them.
                    EntityStatement::allow(
                        Domain::Kernel,
                        Target::Domain(Domain::Module),
                        [
                            SystemPermissions::ModuleLoad,
                            SystemPermissions::ModuleRequest,
                        ],
                    ),
                    // Request modules on its own behalf.
                    EntityStatement::allow(
                        Domain::Kernel,
                        Target::SelfDomain,
                        [SystemPermissions::ModuleRequest],
                    ),
                ],
            },
            SystemEntity::Machined => SystemEntityDefinition {
                entity: self,
                statements: vec![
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
                    // Run modprobe to load modules.
                    EntityStatement::allow(
                        Domain::Init,
                        Target::Domain(Domain::ModprobeExec),
                        [FilePermissions::Execute],
                    ),
                    // Full control of that modprobe, including the transition
                    // into udev_t, which has the module permissions.
                    EntityStatement::allow(
                        Domain::Init,
                        Target::Domain(Domain::Udev),
                        ProcessPermissions::iter(),
                    ),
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
                ],
            },
            SystemEntity::Udev => SystemEntityDefinition {
                entity: self,
                statements: vec![
                    // Read the udevd and udevadm binaries (subset: file). These
                    // and the next rule come from Talos's `service_p` macro.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevExec),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Map,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    // Enter udev_t through them, or run them without a transition.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevExec),
                        [
                            FilePermissions::Entrypoint,
                            FilePermissions::Execute,
                            FilePermissions::ExecuteNoTrans,
                        ],
                    ),
                    // ioctl on libraries (subset: file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Lib),
                        [FilePermissions::Ioctl],
                    ),
                    // Run modprobe, with or without a transition.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::ModprobeExec),
                        [FilePermissions::Execute, FilePermissions::ExecuteNoTrans],
                    ),
                    // Read the modprobe binary (subset: file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::ModprobeExec),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Map,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    // Use the file descriptors the kernel hands modprobe.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Kernel),
                        [FdPermissions::Use],
                    ),
                    // Enter udev_t through modprobe, when the kernel or machined
                    // runs it.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::ModprobeExec),
                        [FilePermissions::Entrypoint],
                    ),
                    // Read the modules (subset: file, dir).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Module),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Map,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Module),
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    // Load the modules, and request them.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Module),
                        [
                            SystemPermissions::ModuleLoad,
                            SystemPermissions::ModuleRequest,
                        ],
                    ),
                    // CAP_SYS_MODULE, in the initial user namespace...
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::SelfDomain,
                        [CapabilityPermissions::SysModule],
                    ),
                    // ...and in any other.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::SelfDomain,
                        [CapUsernsPermissions::SysModule],
                    ),
                    // Loading a module from memory rather than a file, and
                    // requesting one, are checked against the kernel's label.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Kernel),
                        [
                            SystemPermissions::ModuleLoad,
                            SystemPermissions::ModuleRequest,
                        ],
                    ),
                    // Read the rules files (subset: file, dir).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevRules),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Ioctl,
                            FilePermissions::Map,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevRules),
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Ioctl,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    // Rules can set module parameters (subset: file, dir).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::SysModule),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Open,
                            FilePermissions::Read,
                            FilePermissions::Write,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::SysModule),
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    // Relabel device nodes away from the generic device_t
                    // (subset: chr_file, blk_file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Device),
                        [ChrFilePermissions::RelabelFrom],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Device),
                        [BlkFilePermissions::RelabelFrom],
                    ),
                    // TODO: `(allow udev_t device_f (fs_classes (rw relabelto)))`,
                    // which lets udev relabel device nodes to their specific
                    // types, needs the device_f file attribute.
                    //
                    // Add entries to /run, before they transition to udev_run_t.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Run),
                        [DirPermissions::AddName, DirPermissions::Write],
                    ),
                    // Manage the runtime files (subset: file, dir, lnk_file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevRun),
                        [
                            FilePermissions::Create,
                            FilePermissions::GetAttr,
                            FilePermissions::Lock,
                            FilePermissions::Open,
                            FilePermissions::Read,
                            FilePermissions::Rename,
                            FilePermissions::Unlink,
                            FilePermissions::Write,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevRun),
                        [
                            DirPermissions::AddName,
                            DirPermissions::Create,
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::RemoveName,
                            DirPermissions::Search,
                            DirPermissions::Write,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevRun),
                        [
                            LnkFilePermissions::Create,
                            LnkFilePermissions::GetAttr,
                            LnkFilePermissions::Read,
                            LnkFilePermissions::Unlink,
                        ],
                    ),
                    // Manage the control socket (subset: sock_file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::UdevSocket),
                        [
                            SockFilePermissions::Create,
                            SockFilePermissions::GetAttr,
                            SockFilePermissions::SetAttr,
                            SockFilePermissions::Unlink,
                            SockFilePermissions::Write,
                        ],
                    ),
                    // mdadm manages /run/mdadm, and the map, lock and temporary
                    // files in it.
                    EntityStatement::allow(
                        Domain::Udev,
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
                        Domain::Udev,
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
                    // Manage device properties from rules (subset: file, dir,
                    // lnk_file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Sysfs),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Open,
                            FilePermissions::Read,
                            FilePermissions::Write,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Sysfs),
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Sysfs),
                        [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                    ),
                    // Detect containers through machined's /proc/1 entries
                    // (subset: file, dir, lnk_file).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Init),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Ioctl,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Init),
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Init),
                        [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                    ),
                    // Manage the cgroups of the commands udev runs (subset: file,
                    // dir).
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Cgroup),
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Ioctl,
                            FilePermissions::Open,
                            FilePermissions::Read,
                            FilePermissions::Write,
                        ],
                    ),
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Cgroup),
                        [
                            DirPermissions::AddName,
                            DirPermissions::Create,
                            DirPermissions::GetAttr,
                            DirPermissions::Ioctl,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::RemoveName,
                            DirPermissions::Rmdir,
                            DirPermissions::Search,
                            DirPermissions::Write,
                        ],
                    ),
                    // Search the kernel's keyrings.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Kernel),
                        [KeyPermissions::Search],
                    ),
                    // Run dmsetup and other host binaries without a transition.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::BinExec),
                        [FilePermissions::Execute, FilePermissions::ExecuteNoTrans],
                    ),
                    // dmsetup reads the system's IPC limits.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::Domain(Domain::Kernel),
                        [SystemPermissions::IpcInfo],
                    ),
                    // dmsetup synchronises over semaphores, including ones other
                    // processes created.
                    EntityStatement::allow(
                        Domain::Udev,
                        Target::CompositeDomain(CompositeDomain::Any),
                        SemPermissions::iter(),
                    ),
                    // TODO: udev.cil also lets udev_rules_t, udev_hwdb_t,
                    // udev_run_t and mdadm_run_t associate with tmpfs_t (and
                    // udev_rules_t with itself). Those describe objects rather
                    // than an entity's access, so they need a home of their own.
                ],
            },
            SystemEntity::SystemContainerd => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::SystemContainers => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Cri => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Kubelet => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Pods => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::TalosContainers => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Dashboard => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Sandboxd => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::UsermodeHelper => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Virt => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Selinux => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
        }
    }
}
