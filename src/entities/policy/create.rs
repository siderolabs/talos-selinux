// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! The create bucket: the filesystem objects an entity creates, and the types
//! they get.

use std::collections::BTreeSet;

use crate::{
    classes::ObjectClass,
    domains::domain::Domain,
    entities::statement::{CreateAs, EntityStatement},
};

use super::Rule;

/// `creator` creating objects of `classes` in directories of `parent`, with
/// the type `created` names. A rule of
/// [`EntityPolicy::create`](super::EntityPolicy::create).
///
/// See [`EntityStatement::create`] for the rules it lowers to, and when
/// lowering panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Create {
    pub(crate) creator: Domain,
    pub(crate) parent: Domain,
    pub(crate) classes: BTreeSet<ObjectClass>,
    pub(crate) created: CreateAs,
}

impl Create {
    /// `creator` creates objects of `classes` in `parent`, and they inherit
    /// `parent`'s type.
    #[allow(unused)]
    pub(crate) fn inherit(
        creator: Domain,
        parent: Domain,
        classes: impl IntoIterator<Item = ObjectClass>,
    ) -> Create {
        Create {
            creator,
            parent,
            classes: classes.into_iter().collect(),
            created: CreateAs::Parent,
        }
    }

    /// `creator` creates objects of `classes` in `parent` as `created`, which
    /// a type transition picks.
    pub(crate) fn auto(
        creator: Domain,
        parent: Domain,
        classes: impl IntoIterator<Item = ObjectClass>,
        created: Domain,
    ) -> Create {
        Create {
            creator,
            parent,
            classes: classes.into_iter().collect(),
            created: CreateAs::Auto(created),
        }
    }

    /// `creator` creates objects of `classes` in `parent` as `created`, which
    /// it asks for with `setfscreatecon`.
    #[allow(unused)]
    pub(crate) fn requested(
        creator: Domain,
        parent: Domain,
        classes: impl IntoIterator<Item = ObjectClass>,
        created: Domain,
    ) -> Create {
        Create {
            creator,
            parent,
            classes: classes.into_iter().collect(),
            created: CreateAs::Requested(created),
        }
    }
}

impl Rule for Create {
    fn statements(&self) -> Vec<EntityStatement> {
        EntityStatement::create(
            self.creator,
            self.parent,
            self.classes.iter().copied(),
            self.created,
        )
    }
}
