//! The modes other than a launch, each what it takes of its own, the
//! invocation it builds from the options the walk returns, and the execution
//! it selects: removing a tree a launch left, exporting a root file system,
//! listing and applying an overlay's changes, running a command in a session,
//! the Gentoo listings, and the host report.

mod changes;
mod exec;
mod export;
mod gentoo;
mod host_report;
mod remove;

pub(crate) use changes::{
    ChangesArgs, apply_changes, apply_changes_invocation, changes_invocation, list_changes,
};
pub(crate) use exec::exec_invocation;
pub(crate) use export::{ExportArgs, export_invocation, export_rootfs};
pub(crate) use gentoo::{
    ListingArgs, gentoo_installed, gentoo_installed_invocation, gentoo_keyring_horizon,
    gentoo_packages, gentoo_packages_invocation, gentoo_variants, gentoo_variants_invocation,
};
pub(crate) use host_report::{host_report, host_report_invocation};
pub(crate) use remove::{Removal, RemovalArgs, removal_invocation, remove_tree};
