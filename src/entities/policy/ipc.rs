// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The IPC bucket: who an entity talks to on the node.

use crate::{
    cil::{Source, Target},
    classes::{
        PermissionSet,
        permissions::{
            sock_file::SockFilePermissions, unix_stream_socket::UnixStreamSocketPermissions,
        },
    },
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Talking to another process on the node. A rule of
/// [`EntityPolicy::ipc`](super::EntityPolicy::ipc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ipc {
    /// Permissions of IPC classes. Built with [`Ipc::allow`].
    Grant(Grant),
    /// `client` connecting to a unix stream socket that `server` listens on,
    /// through a socket file of `socket_file`.
    ///
    /// The kernel checks `sock_file write` on the socket file, then
    /// `unix_stream_socket connectto` on the listening process's domain. The
    /// client also gets `sock_file getattr`, to stat the socket before it
    /// connects. The `sock_file` rule is a files permission, but it is filed
    /// here, with the connection it serves.
    ConnectStream {
        client: Source,
        server: Target,
        socket_file: Target,
    },
}

impl Ipc {
    /// `source` granted `permissions` on objects of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Ipc`] class, or are empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> Ipc {
        Ipc::Grant(Grant::new(Bucket::Ipc, source, target, permissions))
    }

    /// `client` connects to a unix stream socket that `server` listens on,
    /// through a socket file of `socket_file`.
    pub(crate) fn connect_stream(
        client: impl Into<Source>,
        server: impl Into<Target>,
        socket_file: impl Into<Target>,
    ) -> Ipc {
        Ipc::ConnectStream {
            client: client.into(),
            server: server.into(),
            socket_file: socket_file.into(),
        }
    }
}

impl Rule for Ipc {
    fn statements(&self) -> Vec<EntityStatement> {
        match self {
            Ipc::Grant(grant) => grant.statements(),
            Ipc::ConnectStream {
                client,
                server,
                socket_file,
            } => vec![
                EntityStatement::allow(
                    *client,
                    *socket_file,
                    [SockFilePermissions::GetAttr, SockFilePermissions::Write],
                ),
                EntityStatement::allow(*client, *server, [UnixStreamSocketPermissions::ConnectTo]),
            ],
        }
    }
}
