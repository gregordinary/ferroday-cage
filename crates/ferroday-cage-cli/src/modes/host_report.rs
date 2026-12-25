//! `--host-report`: what this host offers a sandbox, as TOML or as JSON,
//! each facility a table of its own.

use std::process::ExitCode;

use ferroday_cage::host;

use crate::apparmor::Install;
use crate::args::{Invocation, Options};
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::output;

/// What `--host-report` asks for: how the report is printed.
pub(crate) struct HostReportRequest {
    /// Whether the report is printed as JSON rather than TOML.
    pub(crate) json: bool,
}

/// A `--host-report` invocation, from the options its command line gave.
///
/// The report asks the host and nothing else, so it takes no settings, only
/// how it is printed.
pub(crate) fn host_report_invocation(options: Options) -> Result<Invocation, String> {
    Ok(Invocation::HostReport(HostReportRequest {
        json: options.json,
    }))
}

impl HostReportRequest {
    /// Prints what this host offers a sandbox, as TOML, or with `json` the same
    /// document as JSON: `--host-report`.
    ///
    /// Each facility is a table of its own, so a reader asks for the one it
    /// needs and a facility added later adds a table. A facility a launch can
    /// be refused carries `available`, and a `reason` where it is not; the
    /// reason is the library's own description of the blocker.
    pub(crate) fn run(self) -> ExitCode {
        let HostReportRequest { json } = self;
        let facility = |reason| toml::Value::Table(facility(reason));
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
            facility(
                (!seccomp).then(|| "this process cannot install a seccomp filter".to_string()),
            ),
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
        // What `--netstack` needs beyond a sandbox.
        report.insert(
            "tun".to_string(),
            facility(host::tun_blocker().map(|blocker| blocker.to_string())),
        );
        report.insert("key-quota".to_string(), key_quota().into());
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
        report.insert("apparmor-profile".to_string(), apparmor_profile().into());
        if json {
            return output::print_json("the host report", &report);
        }
        let text = match toml::to_string(&report) {
            Ok(text) => text,
            Err(err) => {
                return fail(Diagnostic(Fault::doing(
                    "fcage",
                    "cannot render the host report",
                    &err,
                )));
            }
        };
        output::print_stdout("the host report", |out| out.write_all(text.as_bytes()))
    }
}

/// A facility's table: whether it is `available`, and the `reason` where it is
/// not.
fn facility(reason: Option<String>) -> toml::Table {
    let mut table = toml::Table::new();
    table.insert("available".to_string(), reason.is_none().into());
    if let Some(reason) = reason {
        table.insert("reason".to_string(), reason.into());
    }
    table
}

/// The `key-quota` table: whether the caller's key quota holds another
/// sandbox, and the figures that say so.
///
/// Where there is no quota to read, the table has no figures, and a launch is
/// not refused for one.
fn key_quota() -> toml::Table {
    let Some(quota) = host::key_quota() else {
        return facility(None);
    };
    let left = quota.sandboxes_left();
    let mut table = facility((left == 0).then(|| {
        "the key quota of the user this process runs as is spent, and every running sandbox holds \
         a key; raise kernel.keys.maxkeys and kernel.keys.maxbytes, which are root_maxkeys and \
         root_maxbytes for root, or run fewer sandboxes at once"
            .to_string()
    }));
    for (key, figure) in [
        ("sandboxes-left", left),
        ("keys", quota.keys),
        ("max-keys", quota.max_keys),
        ("bytes", quota.bytes),
        ("max-bytes", quota.max_bytes),
    ] {
        // TOML's integers are signed, and no limit the kernel keeps, a C int
        // each, is near where that tells.
        let figure = i64::try_from(figure).unwrap_or(i64::MAX);
        table.insert(key.to_string(), figure.into());
    }
    table
}

/// The `apparmor-profile` table: what `fcage` can tell of its AppArmor
/// profile's install, the facts and then a verdict on each of the two
/// statements the guide's chapter on the profile makes of it.
///
/// A setting that was not read has no key of its own, and `unread` says why;
/// a verdict it decides is `unknown` rather than a guess either way.
fn apparmor_profile() -> toml::Table {
    let strings = |items: &mut dyn Iterator<Item = String>| -> toml::Value {
        toml::Value::Array(items.map(toml::Value::String).collect())
    };
    let install = Install::read();
    let mut table = toml::Table::new();
    if let Some(binary) = &install.binary {
        table.insert("binary".to_string(), binary.display().to_string().into());
    }
    table.insert("in-force".to_string(), install.in_force.into());
    table.insert(
        "installed-file".to_string(),
        install.installed_file().into(),
    );
    if let Some(linked) = install.statically_linked {
        table.insert("statically-linked".to_string(), linked.into());
    }
    table.insert("c-library".to_string(), install.c_library.into());
    table.insert(
        "other-installed".to_string(),
        strings(
            &mut install
                .other_installed
                .iter()
                .map(|path| path.display().to_string()),
        ),
    );
    table.insert(
        "writable-by-others".to_string(),
        strings(
            &mut install
                .writable_by_others
                .iter()
                .map(|path| path.display().to_string()),
        ),
    );
    for (key, reading) in install.settings() {
        if let Some(value) = reading.value() {
            table.insert(key.to_string(), value.into());
        }
    }
    let unread = install.unread();
    if !unread.is_empty() {
        table.insert("unread".to_string(), strings(&mut unread.into_iter()));
    }
    for (key, verdict) in [
        ("commands-held", install.commands_held()),
        ("other-code-kept-off", install.other_code_kept_off()),
    ] {
        let (word, reasons) = verdict.parts();
        let mut statement = toml::Table::new();
        statement.insert("verdict".to_string(), word.into());
        if !reasons.is_empty() {
            statement.insert("reasons".to_string(), strings(&mut reasons.iter().cloned()));
        }
        table.insert(key.to_string(), statement.into());
    }
    table
}
