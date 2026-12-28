// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

use std::process::ExitCode;

use clap::Parser;

use crate::cli::TalosSELinuxArgs;

mod booleans;
mod cil;
mod classes;
mod cli;
mod config;
mod domains;
mod entities;
mod filesystems;
mod mcs;
mod mls;
mod object;
mod policy;
mod policycaps;
mod rbac;
mod sids;
#[cfg(test)]
mod tests;

fn main() -> ExitCode {
    match TalosSELinuxArgs::parse().run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
