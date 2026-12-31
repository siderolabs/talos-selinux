// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The IPC bucket: who an entity talks to on the node.

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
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
    /// See [`EntityStatement::open_unix_socket`] for the rules it lowers to.
    /// The `sock_file` rule is a files permission, but it is filed here, with
    /// the connection it serves.
    ConnectStream {
        client: Source,
        server: Target,
        socket_file: Target,
    },
    /// `server` listening on a unix stream socket, through a socket file of
    /// `socket_file`.
    ///
    /// See [`EntityStatement::open_unix_listener`] for the rules it lowers
    /// to. Its `sock_file` rule is filed here too.
    ListenStream { server: Source, socket_file: Target },
    /// `sender` sending datagrams to a unix socket that `receiver` has bound,
    /// through a socket file of `socket_file`.
    ///
    /// See [`EntityStatement::open_unix_dgram_socket`] for the rules it
    /// lowers to. Its `sock_file` rule is filed here too.
    ConnectDgram {
        sender: Source,
        receiver: Target,
        socket_file: Target,
    },
    /// `receiver` binding a unix datagram socket, through a socket file of
    /// `socket_file`.
    ///
    /// See [`EntityStatement::open_unix_dgram_listener`] for the rules it
    /// lowers to. Its `sock_file` rule is filed here too.
    ListenDgram {
        receiver: Source,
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

    /// `server` listens on a unix stream socket, through a socket file of
    /// `socket_file`, and serves the connections to it.
    ///
    /// To place the socket file in a directory, use
    /// [`Create`](super::create::Create) alongside.
    pub(crate) fn listen_stream(server: impl Into<Source>, socket_file: impl Into<Target>) -> Ipc {
        Ipc::ListenStream {
            server: server.into(),
            socket_file: socket_file.into(),
        }
    }

    /// `sender` sends datagrams to a unix socket that `receiver` has bound,
    /// through a socket file of `socket_file`. This does not let `receiver`
    /// reply.
    pub(crate) fn connect_dgram(
        sender: impl Into<Source>,
        receiver: impl Into<Target>,
        socket_file: impl Into<Target>,
    ) -> Ipc {
        Ipc::ConnectDgram {
            sender: sender.into(),
            receiver: receiver.into(),
            socket_file: socket_file.into(),
        }
    }

    /// `receiver` binds a unix datagram socket, through a socket file of
    /// `socket_file`, and receives what is sent to it.
    ///
    /// To place the socket file in a directory, use
    /// [`Create`](super::create::Create) alongside.
    pub(crate) fn listen_dgram(receiver: impl Into<Source>, socket_file: impl Into<Target>) -> Ipc {
        Ipc::ListenDgram {
            receiver: receiver.into(),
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
            } => EntityStatement::open_unix_socket(*client, *server, *socket_file),
            Ipc::ListenStream {
                server,
                socket_file,
            } => EntityStatement::open_unix_listener(*server, *socket_file),
            Ipc::ConnectDgram {
                sender,
                receiver,
                socket_file,
            } => EntityStatement::open_unix_dgram_socket(*sender, *receiver, *socket_file),
            Ipc::ListenDgram {
                receiver,
                socket_file,
            } => EntityStatement::open_unix_dgram_listener(*receiver, *socket_file),
        }
    }
}
