// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The network bucket: an entity's network and netlink sockets.

use crate::{
    cil::{Source, Target},
    classes::PermissionSet,
    entities::statement::EntityStatement,
};

use super::{Bucket, Grant, Rule};

/// Access to network and netlink sockets. A rule of
/// [`EntityPolicy::network`](super::EntityPolicy::network).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Network(Grant);

impl Network {
    /// `source` granted `permissions` on objects of `target`.
    ///
    /// # Panics
    ///
    /// When the permissions are not of a [`Bucket::Network`] class, or are
    /// empty.
    pub(crate) fn allow<P: PermissionSet>(
        source: impl Into<Source>,
        target: impl Into<Target>,
        permissions: impl IntoIterator<Item = P>,
    ) -> Network {
        Network(Grant::new(Bucket::Network, source, target, permissions))
    }

    /// `source` has every permission of `P` on its own sockets of that
    /// class, such as `Network::own_sockets::<NetlinkRouteSocketPermissions>`.
    ///
    /// # Panics
    ///
    /// When `P` is not a [`Bucket::Network`] class.
    pub(crate) fn own_sockets<P: PermissionSet>(source: impl Into<Source>) -> Network {
        Network::allow(source, Target::SelfDomain, P::iter())
    }
}

impl Rule for Network {
    fn statements(&self) -> Vec<EntityStatement> {
        self.0.statements()
    }
}
