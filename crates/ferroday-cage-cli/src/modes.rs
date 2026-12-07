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
    ListingArgs, gentoo_installed, gentoo_installed_invocation, gentoo_keyring_horizon,
    gentoo_packages, gentoo_packages_invocation, gentoo_variants, gentoo_variants_invocation,
};
pub(crate) use host_report::{host_report, host_report_invocation};
pub(crate) use remove::{Removal, parse_removal, remove_tree};
