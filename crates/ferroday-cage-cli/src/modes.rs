//! The modes other than a launch, each the parser of its own arguments and
//! the execution it selects: removing a tree a launch left, exporting a root
//! file system, listing and applying an overlay's changes, running a command
//! in a session, the Gentoo listings, and the host report.

mod changes;
mod exec;
mod export;
mod gentoo;
mod host_report;
mod remove;

pub(crate) use changes::{apply_changes, list_changes, parse_apply_changes, parse_changes};
pub(crate) use exec::parse_exec;
pub(crate) use export::{export_rootfs, parse_export};
pub(crate) use gentoo::{
    gentoo_installed, gentoo_keyring_horizon, gentoo_packages, gentoo_variants,
    parse_gentoo_installed, parse_gentoo_keyring, parse_gentoo_packages, parse_gentoo_variants,
};
pub(crate) use host_report::{host_report, parse_host_report};
pub(crate) use remove::{Removal, parse_removal, remove_tree};

use std::ffi::OsString;
use std::path::PathBuf;

/// The tree a mode flag names, refusing an empty value.
///
/// An empty value is almost always a variable that was never set, as in
/// `--remove-rootfs "$ROOT"`, and names no tree the caller meant. It is a usage
/// error here, reported before the mode runs, for a removal and a listing
/// alike.
fn tree_value(flag: &str, value: OsString) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!(
            "{flag} requires a directory, and was given an empty value, which is what an \
             unset variable expands to"
        ));
    }
    Ok(PathBuf::from(value))
}
