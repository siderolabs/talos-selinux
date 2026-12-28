// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//! Multi-category security: the categories that keep domains of the same type,
//! such as pods, apart from one another.

use std::fmt::Display;

use crate::{
    cil::{CILStatement, CompileCILRules},
    object::PolicyObject,
};

use self::CategoryDefinition as Def;

/// A category in the Talos SELinux policy.
///
/// There are [`Category::COUNT`] of them, told apart only by number, so this
/// wraps the number rather than naming each one. The `Display` impl yields the
/// category name exactly as it appears in CIL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Category(u16);

impl Category {
    /// How many categories there are. Container runtimes pick from `c0` to
    /// `c1023`, so the policy has to declare all of those.
    const COUNT: u16 = 1024;

    /// Every category, in order.
    pub(crate) fn iter() -> impl Iterator<Item = Category> {
        (0..Category::COUNT).map(Category)
    }
}

impl Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "c{}", self.0)
    }
}

/// What a category is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CategoryDefinition {
    category: Category,
}

impl CategoryDefinition {
    /// The category this defines.
    pub(crate) fn category(&self) -> Category {
        self.category
    }
}

impl CompileCILRules for CategoryDefinition {
    /// The statement that declares this category.
    fn rules(&self) -> Vec<CILStatement> {
        vec![CILStatement::Category {
            category: self.category,
        }]
    }
}

impl PolicyObject for Category {
    type Definition = CategoryDefinition;

    /// What this category is made of.
    fn definition(self) -> Def {
        Def { category: self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The categories are `c0` to `c1023`, in order.
    #[test]
    fn categories_span_c0_to_c1023() {
        let names: Vec<String> = Category::iter().map(|c| c.to_string()).collect();

        assert_eq!(names.len(), 1024);
        assert_eq!(names.first().map(String::as_str), Some("c0"));
        assert_eq!(names.last().map(String::as_str), Some("c1023"));
        assert!(Category::iter().is_sorted());
    }

    /// Every category compiles to its CIL declaration.
    #[test]
    fn every_category_compiles() {
        for category in Category::iter() {
            assert_eq!(
                category.definition().rules(),
                [CILStatement::Category { category }]
            );
        }
    }
}
