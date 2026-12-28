// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! libvirt/qemu virtual machines.
//!
//! The libvirt daemons (virtqemud, virtstoraged and the rest) run on the host
//! in machined's domain, init_t, so what they need is granted to it here.
//! Before a guest starts, virtqemud labels everything the guest may use with
//! the guest's own categories. A relabel that is denied keeps the guest from
//! starting: libvirt does not carry on with the old label.

use crate::{
    classes::permissions::{
        fifo_file::FifoFilePermissions, file::FilePermissions, process::ProcessPermissions,
        sock_file::SockFilePermissions,
    },
    domains::{composites::CompositeDomain as CD, domain::Domain as D},
    entities::{
        Entity,
        policy::{
            EntityPolicy, devices::DeviceAccess, exec::Exec, files::FileAccess,
            filesystem::FilesystemAccess, ipc::Ipc, processes::ProcessAccess, relabel::Relabel,
        },
    },
};

/// libvirt/qemu virtual machines.
pub(super) struct Virt;

impl Entity for Virt {
    fn policy(&self) -> EntityPolicy {
        EntityPolicy {
            // libvirtd (virtqemud) runs as init_t, and starts QEMU in the
            // guest's sVirt domain with setexeccon. QEMU ships in the `qemu`
            // extension under /usr/local/bin, so it is labeled usr_t: nothing
            // more specific matches it.
            exec: vec![
                Exec::requested(D::Init, D::Usr, D::Svirt),
                Exec::requested(D::Init, D::Usr, D::SvirtTcg),
            ],
            processes: vec![
                // Allow dyntransition alongside transition.
                ProcessAccess::allow(D::Init, D::Svirt, [ProcessPermissions::DynTransition]),
                ProcessAccess::allow(D::Init, D::SvirtTcg, [ProcessPermissions::DynTransition]),
                // QEMU inherits descriptors virtqemud opened, such as the
                // guest's tap devices.
                ProcessAccess::use_fds(CD::Svirt, D::Init),
            ],
            files: vec![
                // QEMU's data files, such as guest firmware, and the shared
                // libraries it loads: those of the extensions under
                // /usr/local/lib, which it may already execute as usr_t, and
                // the host's.
                FileAccess::read(CD::Svirt, D::Usr),
                FileAccess::read(CD::Svirt, D::Lib),
                FileAccess::allow(CD::Svirt, D::Lib, [FilePermissions::Execute]),
                // QEMU's output goes to virtlogd, through a pipe virtlogd
                // made.
                FileAccess::allow(
                    CD::Svirt,
                    D::Init,
                    [
                        FifoFilePermissions::Append,
                        FifoFilePermissions::GetAttr,
                        FifoFilePermissions::Write,
                    ],
                ),
                // The guest's writable disks, and its directory under
                // /var/lib/libvirt/qemu. QEMU locks the images it opens, and
                // queries the filesystem they are on with ioctls.
                FileAccess::manage(CD::Svirt, D::SvirtImage),
                FileAccess::allow(
                    CD::Svirt,
                    D::SvirtImage,
                    [
                        FilePermissions::Ioctl,
                        FilePermissions::Lock,
                        FilePermissions::Map,
                    ],
                ),
                // The sockets QEMU listens on in that directory: its monitor
                // and VNC.
                FileAccess::allow(
                    CD::Svirt,
                    D::SvirtImage,
                    [
                        SockFilePermissions::Create,
                        SockFilePermissions::GetAttr,
                        SockFilePermissions::SetAttr,
                        SockFilePermissions::Unlink,
                    ],
                ),
                // Read-only media, such as installation images and cloud-init
                // seeds.
                FileAccess::read(CD::Svirt, D::VirtContent),
                FileAccess::allow(CD::Svirt, D::VirtContent, [FilePermissions::Lock]),
                // The libvirt daemons create, probe, resize and delete the
                // same disks, and clean up the guest's directory and the
                // sockets left in it.
                FileAccess::manage(D::Init, D::SvirtImage),
                FileAccess::allow(D::Init, D::SvirtImage, [SockFilePermissions::Unlink]),
                FileAccess::read(D::Init, D::VirtContent),
            ],
            relabel: [
                // Storage pools are directories on user volumes, so volumes
                // are created ephemeral_t. virtqemud labels a disk for the
                // guest that uses it, and puts the old label back once the
                // guest stops. Having both directions also lets it move a
                // disk from one guest's categories to another's, where the
                // type stays the same.
                Relabel::pairs(
                    D::Init,
                    [
                        (D::Ephemeral, D::SvirtImage),
                        (D::SvirtImage, D::Ephemeral),
                        (D::Ephemeral, D::VirtContent),
                        (D::VirtContent, D::Ephemeral),
                    ],
                ),
                // macvtap devices, one for each guest interface attached to a
                // host link. devtmpfs creates them device_t; virtqemud opens
                // the device, then relabels it through the descriptor.
                vec![Relabel::between(D::Init, D::Device, D::TapDevice)],
            ]
            .concat(),
            devices: vec![
                // QEMU creates the VM and its vCPUs with ioctls on /dev/kvm.
                // Only svirt_t: svirt_tcg_t emulates the CPU in software and
                // never opens it.
                DeviceAccess::read_write_chr(D::Svirt, D::KvmDevice),
                // virtqemud opens a macvtap device while it is still
                // device_t, and keeps using it once relabelled. /dev/net/tun,
                // which it creates bridged interfaces with, stays device_t.
                DeviceAccess::read_write_chr(D::Init, D::Device),
                DeviceAccess::read_write_chr(D::Init, D::TapDevice),
                // The guest's network traffic goes through the macvtap
                // descriptor QEMU inherits.
                DeviceAccess::read_write_chr(CD::Svirt, D::TapDevice),
            ],
            filesystem: vec![
                // Both device nodes are relabelled in place, on devtmpfs.
                FilesystemAccess::associate(D::KvmDevice, D::Device),
                FilesystemAccess::associate(D::TapDevice, D::Device),
                // When libvirt gives QEMU a private /dev, it creates the node
                // on tmpfs and copies the label of the host node onto it.
                FilesystemAccess::associate(D::KvmDevice, D::Tmpfs),
                // Images live on EPHEMERAL and user volumes.
                FilesystemAccess::associate(D::SvirtImage, D::Fs),
                FilesystemAccess::associate(D::VirtContent, D::Fs),
            ],
            ipc: vec![
                // virtqemud drives QEMU over its monitor socket, and machined
                // connects to the guest's VNC socket.
                Ipc::connect_stream(D::Init, CD::Svirt, D::SvirtImage),
            ],
            ..Default::default()
        }
    }
}
