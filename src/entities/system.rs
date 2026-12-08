//! The services that ship with Talos.

use strum::{EnumIter, IntoEnumIterator};

use crate::{
    cil::{CILStatement, CompileCILRules, Target},
    classes::{
        ObjectClass, blk_file::BlkFilePermissions, cap_userns::CapUsernsPermissions,
        capability::CapabilityPermissions, capability2::Capability2Permissions,
        chr_file::ChrFilePermissions, dir::DirPermissions, fd::FdPermissions,
        file::FilePermissions, filesystem::FilesystemPermissions, key::KeyPermissions,
        lnk_file::LnkFilePermissions, process::ProcessPermissions, process2::Process2Permissions,
        security::SecurityPermissions, sem::SemPermissions, sock_file::SockFilePermissions,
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
    /// The system entity this definition belongs to.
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
                    // That modprobe runs in udev_t.
                    EntityStatement::process_transition(
                        Domain::Kernel,
                        Domain::ModprobeExec,
                        Domain::Udev,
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
                    // That modprobe runs in udev_t.
                    EntityStatement::process_transition(
                        Domain::Init,
                        Domain::ModprobeExec,
                        Domain::Udev,
                    ),
                    // Full control of that modprobe, including the transition
                    // into udev_t, which has the module permissions.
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
                    // What udev creates in /run is udev_run_t.
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::File,
                        Domain::UdevRun,
                    ),
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::Dir,
                        Domain::UdevRun,
                    ),
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::LnkFile,
                        Domain::UdevRun,
                    ),
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::ChrFile,
                        Domain::UdevRun,
                    ),
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::BlkFile,
                        Domain::UdevRun,
                    ),
                    EntityStatement::type_transition(
                        Domain::Udev,
                        Domain::Run,
                        ObjectClass::FifoFile,
                        Domain::UdevRun,
                    ),
                    // TODO: `(typetransition udev_t not_udev_socket_t sock_file
                    // udev_socket_t)`, which labels the control socket wherever
                    // udev creates it, needs an attribute for every type but
                    // udev_socket_t.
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
                    // TODO: `(typetransition udev_t run_t dir "mdadm"
                    // mdadm_run_t)`, which labels the /run/mdadm that mdadm
                    // creates, needs named transitions. Until then it is
                    // udev_run_t.
                    //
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
                statements: vec![
                    // Containers that asked for machined access reach the
                    // socket under /system/run (subset: dir).
                    EntityStatement::allow(
                        Domain::TaloscontainerMachined,
                        Domain::SystemRun,
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                    // Talk to machined: write the socket file (subset:
                    // sock_file)...
                    EntityStatement::allow(
                        Domain::TaloscontainerMachined,
                        Domain::MachineSocket,
                        [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                    ),
                    // ...and connect to the domain listening on it.
                    EntityStatement::allow(
                        Domain::TaloscontainerMachined,
                        Domain::Init,
                        [UnixStreamSocketPermissions::ConnectTo],
                    ),
                ],
            },
            SystemEntity::Dashboard => SystemEntityDefinition {
                entity: self,
                statements: [
                    service_entry(Domain::Dashboard, Domain::InitExec),
                    vec![
                        // The TTY (subset: chr_file, dir).
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Device,
                            [
                                ChrFilePermissions::GetAttr,
                                ChrFilePermissions::Ioctl,
                                ChrFilePermissions::Open,
                                ChrFilePermissions::Read,
                                ChrFilePermissions::Write,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Device,
                            [
                                DirPermissions::GetAttr,
                                DirPermissions::Open,
                                DirPermissions::Read,
                                DirPermissions::Search,
                            ],
                        ),
                        // The machine ID and similar (subset: file, dir,
                        // lnk_file).
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Etc,
                            [
                                FilePermissions::GetAttr,
                                FilePermissions::Open,
                                FilePermissions::Read,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Etc,
                            [
                                DirPermissions::GetAttr,
                                DirPermissions::Open,
                                DirPermissions::Read,
                                DirPermissions::Search,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Etc,
                            [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                        ),
                        // Talk to machined: write the socket file (subset:
                        // sock_file)...
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::MachineSocket,
                            [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                        ),
                        // ...and connect to the domain listening on it.
                        EntityStatement::allow(
                            Domain::Dashboard,
                            Domain::Init,
                            [UnixStreamSocketPermissions::ConnectTo],
                        ),
                    ],
                ]
                .concat(),
            },
            // sandboxd is PID 1 of the sandbox PID and mount namespace. It
            // launches the CRI, the kubelet and the pods into it, so it gets
            // machined's rights over the service domains, and none of
            // machined's wider machine management.
            SystemEntity::Sandboxd => SystemEntityDefinition {
                entity: self,
                statements: [
                    service_entry(Domain::Sandboxd, Domain::InitExec),
                    vec![
                        // Start services in their own domains, and stop them.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [
                                ProcessPermissions::Transition,
                                ProcessPermissions::Signal,
                                ProcessPermissions::SigKill,
                            ],
                        ),
                        // The service binaries are on the NOSUID rootfs squashfs.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [Process2Permissions::NoSuidTransition],
                        ),
                        // Everything else on a service's process but ptrace
                        // (`process_classes (full)`).
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            ProcessPermissions::iter()
                                .filter(|permission| *permission != ProcessPermissions::Ptrace),
                        ),
                        // The services' /proc entries, e.g. to set their OOM
                        // score (subset: file, dir, lnk_file).
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [
                                FilePermissions::GetAttr,
                                FilePermissions::Open,
                                FilePermissions::Read,
                                FilePermissions::Write,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [
                                DirPermissions::GetAttr,
                                DirPermissions::Open,
                                DirPermissions::Read,
                                DirPermissions::Search,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [LnkFilePermissions::GetAttr, LnkFilePermissions::Read],
                        ),
                        // Use the file descriptors services hand back.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [FdPermissions::Use],
                        ),
                        // Manage the services' keyrings.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            CompositeDomain::Service,
                            [
                                KeyPermissions::View,
                                KeyPermissions::Read,
                                KeyPermissions::Write,
                                KeyPermissions::Search,
                                KeyPermissions::Link,
                                KeyPermissions::SetAttr,
                                KeyPermissions::Create,
                            ],
                        ),
                        // TODO: `(allow sandboxd_t service_exec_f (file (execute)))`
                        // and `(allow sandboxd_t service_exec_f (fs_classes (ro)))`,
                        // which let sandboxd execute the service binaries, need
                        // the service_exec_f file attribute.
                        //
                        // Anchor the namespace: replace the host procfs with one
                        // scoped to the new PID namespace.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            Domain::Procfs,
                            [
                                FilesystemPermissions::Mount,
                                FilesystemPermissions::Remount,
                                FilesystemPermissions::Unmount,
                            ],
                        ),
                        // Once the host procfs is detached, the mountpoint is the
                        // rootfs's /proc directory, also procfs_t.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            Domain::Procfs,
                            [DirPermissions::MountOn],
                        ),
                        // The control and per-service sockets, which machined
                        // creates.
                        EntityStatement::allow(
                            Domain::Sandboxd,
                            Domain::Init,
                            [
                                UnixStreamSocketPermissions::Read,
                                UnixStreamSocketPermissions::Write,
                                UnixStreamSocketPermissions::GetAttr,
                                UnixStreamSocketPermissions::GetOpt,
                                UnixStreamSocketPermissions::SetOpt,
                                UnixStreamSocketPermissions::Shutdown,
                            ],
                        ),
                        // A launched service inherits sandboxd's file
                        // descriptors across execve.
                        EntityStatement::allow(
                            CompositeDomain::Service,
                            Domain::Sandboxd,
                            [FdPermissions::Use],
                        ),
                        // machined signals services through the pidfds sandboxd
                        // opens and passes back over the control socket.
                        EntityStatement::allow(
                            Domain::Init,
                            Domain::Sandboxd,
                            [FdPermissions::Use],
                        ),
                    ],
                ]
                .concat(),
            },
            // The kernel spawns every usermode helper (request_module() as
            // /sbin/modprobe, orderly_poweroff() as /sbin/poweroff) by executing
            // machined, which dispatches on argv[0].
            SystemEntity::UsermodeHelper => SystemEntityDefinition {
                entity: self,
                statements: [
                    service_entry(Domain::UsermodeHelper, Domain::InitExec),
                    vec![
                        // The policy is loaded after the kernel has started
                        // init, so the only init_exec_t the kernel executes is
                        // the usermode helper.
                        EntityStatement::allow(
                            Domain::Kernel,
                            Domain::InitExec,
                            [FilePermissions::Execute],
                        ),
                        EntityStatement::process_transition(
                            Domain::Kernel,
                            Domain::InitExec,
                            Domain::UsermodeHelper,
                        ),
                        // Full control of the helper, including the transition.
                        EntityStatement::allow(
                            Domain::Kernel,
                            Domain::UsermodeHelper,
                            ProcessPermissions::iter(),
                        ),
                        // init is on the NOSUID rootfs squashfs, and kernel_t
                        // isn't a service, so it doesn't get this from the
                        // service rules.
                        EntityStatement::allow(
                            Domain::Kernel,
                            Domain::UsermodeHelper,
                            [Process2Permissions::NoSuidTransition],
                        ),
                        // Use the file descriptors the kernel hands the helper.
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Kernel,
                            [FdPermissions::Use],
                        ),
                        // The modprobe helper checks that a kernel thread
                        // spawned it, through /proc/<ppid>/stat (subset: file,
                        // dir).
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Kernel,
                            [
                                FilePermissions::GetAttr,
                                FilePermissions::Open,
                                FilePermissions::Read,
                            ],
                        ),
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Kernel,
                            [
                                DirPermissions::GetAttr,
                                DirPermissions::Open,
                                DirPermissions::Read,
                                DirPermissions::Search,
                            ],
                        ),
                        // Talk to machined, for module parameters and shutdown:
                        // write the socket file (subset: sock_file)...
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::MachineSocket,
                            [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                        ),
                        // ...and connect to the domain listening on it.
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Init,
                            [UnixStreamSocketPermissions::ConnectTo],
                        ),
                        // The modprobe helper loads the module itself.
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Module,
                            [SystemPermissions::ModuleLoad],
                        ),
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Target::SelfDomain,
                            [CapabilityPermissions::SysModule],
                        ),
                        // Module signature verification searches the kernel's
                        // keyrings.
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Kernel,
                            [KeyPermissions::Search],
                        ),
                        // Log to /dev/kmsg, which is opened read-write.
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Target::SelfDomain,
                            [Capability2Permissions::Syslog],
                        ),
                        EntityStatement::allow(
                            Domain::UsermodeHelper,
                            Domain::Kernel,
                            [SystemPermissions::SyslogRead],
                        ),
                    ],
                ]
                .concat(),
            },
            SystemEntity::Virt => SystemEntityDefinition {
                entity: self,
                statements: vec![],
            },
            SystemEntity::Selinux => SystemEntityDefinition {
                entity: self,
                statements: vec![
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
                        CompositeDomain::Any,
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
                        CompositeDomain::Any,
                        Domain::Selinuxfs,
                        [
                            FilePermissions::GetAttr,
                            FilePermissions::Open,
                            FilePermissions::Read,
                        ],
                    ),
                    EntityStatement::allow(
                        CompositeDomain::Any,
                        Domain::Selinuxfs,
                        [
                            DirPermissions::GetAttr,
                            DirPermissions::Open,
                            DirPermissions::Read,
                            DirPermissions::Search,
                        ],
                    ),
                ],
            },
        }
    }
}

/// The rules that let `domain` be entered through `executable`: the port of
/// Talos's `service_p` macro, less its attribute memberships.
fn service_entry(domain: Domain, executable: Domain) -> Vec<EntityStatement> {
    vec![
        // Read the executable (subset: file).
        EntityStatement::allow(
            domain,
            executable,
            [
                FilePermissions::GetAttr,
                FilePermissions::Map,
                FilePermissions::Open,
                FilePermissions::Read,
            ],
        ),
        // Enter the domain through it, or run it without a transition.
        EntityStatement::allow(
            domain,
            executable,
            [
                FilePermissions::Entrypoint,
                FilePermissions::Execute,
                FilePermissions::ExecuteNoTrans,
            ],
        ),
    ]
}
