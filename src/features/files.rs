// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::fmt::Display;

/// A path a domain labels, emitted as a `filecon` for the domain's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct FileContext {
    /// The path, as a regular expression matched against the whole path.
    pub(crate) path: &'static str,
    /// The kind of file the label applies to.
    pub(crate) kind: FileKind,
}

impl FileContext {
    /// Files of `kind` whose path matches `path`.
    pub(crate) const fn new(path: &'static str, kind: FileKind) -> Self {
        FileContext { path, kind }
    }
}

/// The kinds of file a `filecon` can apply to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum FileKind {
    /// Regular files.
    File,
    /// Directories.
    Dir,
    /// Character devices.
    Char,
    /// Block devices.
    Block,
    /// Unix sockets.
    Socket,
    /// Named pipes.
    Pipe,
    /// Symbolic links.
    Symlink,
    /// Every kind of file.
    Any,
}

impl Display for FileKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileKind::File => write!(f, "file"),
            FileKind::Dir => write!(f, "dir"),
            FileKind::Char => write!(f, "char"),
            FileKind::Block => write!(f, "block"),
            FileKind::Socket => write!(f, "socket"),
            FileKind::Pipe => write!(f, "pipe"),
            FileKind::Symlink => write!(f, "symlink"),
            FileKind::Any => write!(f, "any"),
        }
    }
}
