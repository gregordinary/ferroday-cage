//! The modes other than a launch, each what it takes of its own, the
//! invocation it builds from the options the walk returns, and the execution
//! it selects: removing a tree a launch left, exporting a root file system,
//! listing and applying an overlay's changes, running a command in a session,
//! answering what a run's network stack asks, the Gentoo listings, the keyring horizons, the host report, the AppArmor
//! profile, and the profile several compose.

mod apparmor;
mod approve;
mod changes;
mod exec;
mod export;
mod gentoo;
mod host_report;
mod keyring;
mod print_profile;
mod remove;

pub(crate) use apparmor::apparmor_profile;
pub(crate) use approve::{ApproveRequest, approve_invocation};
pub(crate) use changes::{
    ApplyChangesRequest, ChangesArgs, ChangesRequest, apply_changes_invocation, changes_invocation,
};
pub(crate) use exec::{ExecRequest, exec_invocation};
pub(crate) use export::{ExportArgs, ExportRequest, export_invocation};
pub(crate) use gentoo::{
    GentooInstalledRequest, GentooPackagesRequest, GentooVariantsRequest, ListingArgs,
    gentoo_installed_invocation, gentoo_packages_invocation, gentoo_variants_invocation,
};
pub(crate) use host_report::{HostReportRequest, host_report_invocation};
pub(crate) use keyring::{DebianKeyringRequest, debian_keyring_invocation, gentoo_keyring_horizon};
pub(crate) use print_profile::{PrintProfileRequest, print_profile_invocation};
pub(crate) use remove::{Removal, RemovalArgs, RemoveRequest, removal_invocation};
