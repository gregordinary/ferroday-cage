//! The modes other than a launch, each the parser of its own arguments and
//! the execution it selects: removing a tree a launch left, exporting a root
//! file system, listing and applying an overlay's changes, running a command
//! in a session, the Gentoo listings, and the host report.

mod changes;
mod exec;
mod export;
mod gentoo;
mod remove;

pub(crate) use changes::{apply_changes, list_changes, parse_apply_changes, parse_changes};
pub(crate) use exec::parse_exec;
pub(crate) use export::{export_rootfs, parse_export};
pub(crate) use gentoo::{
    gentoo_installed, gentoo_keyring_horizon, gentoo_packages, gentoo_variants,
    parse_gentoo_installed, parse_gentoo_keyring, parse_gentoo_packages, parse_gentoo_variants,
};
pub(crate) use remove::{Removal, parse_removal, remove_tree};

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Invocation, help_or_version, mode_conflict};
use crate::exit::fail;
use crate::output;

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

/// Parses a `--host-report` command line, excluding the program name.
///
/// The report asks the host and nothing else, so it takes no settings, only
/// how it is printed.
pub(crate) fn parse_host_report(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg != "--host-report" {
            return Err(mode_conflict(
                &arg,
                "--host-report",
                &["--host-report", "--json"],
            ));
        }
    }
    Ok(Invocation::HostReport { json })
}

/// Prints what this host offers a sandbox, as TOML, or with `json` the same
/// document as JSON: `--host-report`.
///
/// Each facility is a table of its own, so a reader asks for the one it needs
/// and a facility added later adds a table. A facility a launch can be refused
/// carries `available`, and a `reason` where it is not; the reason is the
/// library's own description of the blocker.
pub(crate) fn host_report(json: bool) -> ExitCode {
    use ferroday_cage::host;
    let facility = |reason: Option<String>| {
        let mut table = toml::Table::new();
        table.insert("available".to_string(), reason.is_none().into());
        if let Some(reason) = reason {
            table.insert("reason".to_string(), reason.into());
        }
        toml::Value::Table(table)
    };
    let mut report = toml::Table::new();
    report.insert(
        "user-namespaces".to_string(),
        facility(host::userns_blocker().map(|blocker| blocker.to_string())),
    );
    let mut landlock = toml::Table::new();
    landlock.insert(
        "abi".to_string(),
        i64::from(host::landlock_abi().unwrap_or(0)).into(),
    );
    report.insert("landlock".to_string(), landlock.into());
    let seccomp = host::seccomp_available();
    report.insert(
        "seccomp".to_string(),
        facility((!seccomp).then(|| "this process cannot install a seccomp filter".to_string())),
    );
    // What `--seccomp-reports` needs beyond a filter: a listener of its own.
    report.insert(
        "seccomp-listener".to_string(),
        facility(match (seccomp, host::seccomp_listener_available()) {
            (_, true) => None,
            (false, false) => Some("this process cannot install a seccomp filter".to_string()),
            (true, false) => Some(
                "a seccomp filter this process runs under holds the one listener a process \
                 may have"
                    .to_string(),
            ),
        }),
    );
    report.insert(
        "procfs".to_string(),
        facility(host::procfs_blocker().map(|blocker| blocker.to_string())),
    );
    report.insert(
        "range-map".to_string(),
        facility(host::range_map_blocker().map(|blocker| blocker.to_string())),
    );
    let mut cgroup = toml::Table::new();
    if let Some(own) = host::own_cgroup() {
        cgroup.insert("own".to_string(), own.display().to_string().into());
    }
    report.insert("cgroup".to_string(), cgroup.into());
    let mut confinement = toml::Table::new();
    match host::confinement() {
        None => {
            confinement.insert("confined".to_string(), false.into());
        }
        Some(host::Confinement::AppArmor { profile, mode, .. }) => {
            confinement.insert("confined".to_string(), true.into());
            confinement.insert("module".to_string(), "apparmor".into());
            confinement.insert("profile".to_string(), profile.into());
            confinement.insert("mode".to_string(), mode.into());
        }
        Some(other) => {
            confinement.insert("confined".to_string(), true.into());
            confinement.insert("description".to_string(), other.to_string().into());
        }
    }
    report.insert("confinement".to_string(), confinement.into());
    if json {
        return output::print_json("the host report", &report);
    }
    let text = match toml::to_string(&report) {
        Ok(text) => text,
        Err(err) => return fail(format!("cannot render the host report: {err}")),
    };
    output::print_stdout("the host report", |out| out.write_all(text.as_bytes()))
}
