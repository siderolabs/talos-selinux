// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::{
    env,
    fs::write,
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{cil::CompileCILRules, policy::Policy};

#[derive(clap::Parser, Debug)]
pub(super) struct TalosSELinuxArgs {
    #[command(subcommand)]
    pub(super) command: TalosSELinuxCommand,
}

#[derive(clap::Subcommand, Debug)]
pub(super) enum TalosSELinuxCommand {
    /// Generate the policy as CIL.
    Generate(GenerateArgs),
}

#[derive(clap::Args, Debug)]
pub(super) struct GenerateArgs {
    /// Location to write the CIL policy to.
    #[arg(short, long)]
    pub(super) output: String,

    /// Also compile the policy with secilc, which must be on PATH. The binary
    /// policy and file_contexts are written next to the CIL output.
    #[arg(short, long)]
    pub(super) compile: bool,
}

impl TalosSELinuxArgs {
    pub(super) fn run(&self) -> io::Result<()> {
        match &self.command {
            TalosSELinuxCommand::Generate(args) => args.generate(),
        }
    }
}

impl GenerateArgs {
    /// Writes the policy to the output location, then compiles it with secilc
    /// if asked to.
    pub(super) fn generate(&self) -> io::Result<()> {
        // Look for secilc first, so a missing one fails before anything is written.
        let secilc = match self.compile {
            true => Some(find_secilc()?),
            false => None,
        };

        let cil: String = Policy::new()
            .rules()
            .iter()
            .map(|rule| format!("{rule}\n"))
            .collect();
        write(&self.output, cil)?;

        if let Some(secilc) = secilc {
            compile_cil(&secilc, Path::new(&self.output))?;
        }

        Ok(())
    }
}

/// The first executable `secilc` in a directory on PATH.
fn find_secilc() -> io::Result<PathBuf> {
    env::var_os("PATH")
        .iter()
        .flat_map(env::split_paths)
        .map(|dir| dir.join("secilc"))
        .find(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "secilc not found on PATH"))
}

/// Compiles the CIL policy at `cil` with `secilc`, in the directory `cil` is
/// in, so the binary policy and file_contexts land next to it.
fn compile_cil(secilc: &Path, cil: &Path) -> io::Result<()> {
    let cil = cil.canonicalize()?;
    let dir = cil.parent().unwrap_or(Path::new("/"));

    let status = Command::new(secilc).arg(&cil).current_dir(dir).status()?;

    match status.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!("secilc failed: {status}"))),
    }
}
