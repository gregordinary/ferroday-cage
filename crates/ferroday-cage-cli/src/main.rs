//! The ferroday-cage command-line interface.
//!
//! `fcage` runs a command inside an unprivileged Linux sandbox built by the
//! ferroday-cage library: fresh namespaces, the given root filesystem
//! presented at `/` with the default mount profile assembled over it, and
//! the calling user mapped to root inside. Almost every flag maps onto a call
//! on the library's builder, and `--profile` loads a sandbox specification,
//! TOML or JSON, through the library's `serde` feature; the binary contains
//! no sandboxing logic of its own. `--restrict` selects the library's
//! restriction fallback instead: Landlock and seccomp confinement of a
//! plain process, for hosts without unprivileged user namespaces.
//!
//! Not every flag configures a launch. The `--provision-*` family publishes a
//! rootfs before the command runs, and given without a command provisions and
//! exits. `--remove-rootfs` deletes a provisioned rootfs and `--export-rootfs`
//! writes one to a tar archive, each a mode of its own that accepts no other
//! option. All three carry the library's `provision` calls to a shell prompt,
//! which is the whole lifecycle of a rootfs: make it, ship it, delete it.
//!
//! The binary is built with every library feature enabled, so any profile the
//! library accepts loads here, and every capability of the launch builder --
//! `CageBuilder`, and the `RestrictionBuilder` behind `--restrict` -- has a
//! flag. Two library seams have no command-line form, because neither is
//! expressible as an argument: `Stdio::Fd`, which hands the command an open
//! descriptor, and `CageBuilder::id_mapper`, which supplies an identity-map
//! delegate as code. `--stdin` therefore offers the two dispositions a profile
//! can name, and `--identity-map` the delegates the library bundles. The output
//! pair has no flag at all: a shell already spells both of its dispositions,
//! and a profile carries `stdout` and `stderr` where they belong. `fcage` does
//! reach for `Stdio::Fd` itself, for one purpose: a standard stream that is a
//! file is relayed through a pipe rather than handed to the command, which
//! [`streams`] explains.
//!
//! The same holds for the native network stack: every `NetStackBuilder` setting
//! has a `--netstack-*` flag, and a profile's `[netstack]` table carries the
//! builder's own format, which the library's sandbox format has no key for.
//! The provisioners are narrower, and deliberately:
//! each one's bootstrap surface has flags, including the plan and pin documents
//! that make an install reproducible, but a *layered* build has none. A
//! provisioner given a base layer produces an increment in a disposable overlay
//! upper rather than a published rootfs, which is a mode `fcage` does not have;
//! and only Gentoo has read-only inspection modes, because only its archive
//! publishes the enumerations they print. `tools/parity.toml` records the whole
//! comparison, setting by setting, and a check holds it to the code.

mod args;
mod client;
mod events;
mod exit;
mod forward;
mod listing;
mod netstack;
mod output;
mod profile;
mod seccomp;
mod session;
mod streams;
mod terminal;

use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ferroday_cage::provision::alpine::{Alpine, KeySet as AlpineKeySet};
use ferroday_cage::provision::debian::Debian;
use ferroday_cage::provision::gentoo::Gentoo;
use ferroday_cage::provision::{
    ChangeSet, Interrupt, Protected, Provision, ProvisionError, Provisioned, Tarball,
};
use ferroday_cage::relay::{Escalation, Signals};
use ferroday_cage::{
    Cage, CageBuilder, Error, ErrorChain, ExitStatus, IdentityMap, NetStack, NetStackBuilder,
    NetStackError, NetStackHandle, Network, Overlay, Pending, ResolvedCgroup, ResolvedInputs,
    Restriction, RestrictionBuilder, Running, Stdio,
};

use crate::args::{
    AlpineKeys, Arity, CapsChoice, Invocation, Joining, Options, compose_seccomp, fetchable_mirror,
    flag_value, help_or_version, into_string, mode_conflict, mode_value, parse, parse_epoch,
    parse_identity_map, parse_pointer_age, parse_seconds, parse_stdin, relative_value, usage,
    value_for,
};
use crate::events::{EndReason, Event};
use crate::exit::{
    Diagnostic, Ended, Failure, USAGE, conclude, fail, finish, settle, settled_code, usage_error,
};
use crate::profile::{NETSTACK_TABLE, Profile, ProfileFormat, load_profile};

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            output::print_stdout("the help", |out| out.write_all(usage().as_bytes()))
        }
        Ok(Invocation::Version) => output::print_stdout("the version", |out| {
            // Both numbers, because they move independently: one `fcage`
            // release can be built against several library releases, and the
            // library is where a containment defect would be.
            writeln!(
                out,
                "fcage {} (ferroday-cage {})",
                env!("CARGO_PKG_VERSION"),
                ferroday_cage::VERSION,
            )
        }),
        Ok(Invocation::Run(options)) => run(*options),
        Ok(Invocation::Exec { call, events }) => match open_event_stream(events.as_deref()) {
            Ok(()) => client::run(*call),
            Err(code) => code,
        },
        Ok(Invocation::Remove { dest, map, removal }) => remove_tree(&dest, map, removal),
        Ok(Invocation::GentooVariants {
            architecture,
            mirror,
            fallbacks,
            max_pointer_age,
        }) => gentoo_variants(
            &architecture,
            mirror.as_deref(),
            &fallbacks,
            max_pointer_age,
        ),
        Ok(Invocation::GentooPackages {
            architecture,
            binhost,
            mirror,
            fallbacks,
        }) => gentoo_packages(&architecture, &binhost, mirror.as_deref(), &fallbacks),
        Ok(Invocation::GentooInstalled { root }) => gentoo_installed(&root),
        Ok(Invocation::GentooKeyring) => gentoo_keyring_horizon(),
        Ok(Invocation::HostReport { json }) => host_report(json),
        Ok(Invocation::Export {
            source,
            dest,
            map,
            clamp_mtime,
        }) => export_rootfs(&source, dest.as_deref(), map, clamp_mtime),
        Ok(Invocation::Changes { overlay, json }) => list_changes(&overlay, json),
        Ok(Invocation::ApplyChanges {
            overlay,
            to,
            protected,
            only,
            since,
            links_leading_out,
            json,
        }) => apply_changes(
            &overlay,
            &to,
            protected,
            only,
            since,
            links_leading_out,
            json,
        ),
        Err(message) => usage_error(format_args!("{message}")),
    }
}

/// What a removal deletes, besides the tree it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// A published rootfs, with its `<dest>.lock` sibling unless `--keep-lock`
    /// declines it.
    Rootfs { remove_lock: bool },
    /// An overlay upper, with the work directory the library keeps beside it.
    OverlayUpper,
}

/// The flags that select a removal, each with what it removes. Exactly one
/// names the tree.
const REMOVALS: [(&str, Removal); 2] = [
    ("--remove-rootfs", Removal::Rootfs { remove_lock: true }),
    ("--remove-overlay-upper", Removal::OverlayUpper),
];

/// The removal flag `arg` is, in either form, with the value it carries when
/// it is written joined.
fn removal_flag(arg: &OsStr) -> Option<(&'static str, Removal, Option<OsString>)> {
    REMOVALS.into_iter().find_map(|(flag, removal)| {
        if arg == flag {
            return Some((flag, removal, None));
        }
        let joined = flag_value(arg, format!("{flag}=").as_bytes())?;
        Some((flag, removal, Some(joined)))
    })
}

/// Parses a `--remove-rootfs` or `--remove-overlay-upper` command line,
/// excluding the program name.
///
/// A removal takes the tree, the identity map it was written under, and for a
/// rootfs whether the lock sibling goes with it. Every other flag configures a
/// launch that does not happen here, so naming one is a usage error rather than
/// a setting with no effect. So is `--keep-lock` beside an overlay upper, whose
/// removal never takes a lock.
fn parse_removal(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    // Named in a refusal: the flag that selected the mode, wherever it sits.
    let mode = args
        .iter()
        .find_map(|arg| removal_flag(arg))
        .map_or("--remove-rootfs", |(flag, _, _)| flag);
    let mut target: Option<(&'static str, Removal, PathBuf)> = None;
    // The same default the library's own removal carries: a tree written by a
    // bundled-delegate sandbox is the case that needs the escalation at all.
    let mut map = IdentityMap::Subordinate;
    // The library's default is to take the lock. Provisioning wrote
    // `<dest>.lock`, so for the published rootfs `--remove-rootfs` is named on,
    // the two round-trip together; `--keep-lock` is for the `dest` that merely
    // holds such trees.
    let mut keep_lock = false;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some((flag, removal, joined)) = removal_flag(&arg) {
            let dest = match joined {
                Some(value) => value,
                None => value_for(flag, "a value", Arity::One, &mut args)?,
            };
            if let Some((named, _, _)) = target
                && named != flag
            {
                return Err(format!("{named} and {flag} are alternatives"));
            }
            target = Some((flag, removal, removal_target(flag, dest)?));
        } else if let Some(value) = mode_value("--identity-map", &arg, &mut args)? {
            map = parse_identity_map("--identity-map", &into_string("--identity-map", value)?)?;
        } else if arg == "--keep-lock" {
            keep_lock = true;
        } else {
            return Err(mode_conflict(
                &arg,
                mode,
                &[
                    "--remove-rootfs",
                    "--remove-overlay-upper",
                    "--identity-map",
                    "--keep-lock",
                ],
            ));
        }
    }

    // The caller established that a removal flag is present, so this is a
    // guard rather than a live path: the only value-taking flag here would
    // reject a removal flag as a map spelling before reaching it. It stays a
    // usage error rather than an `expect` because what upholds it is the shape
    // of the argument vector, not an invariant of this module.
    let (flag, removal, dest) = target.ok_or_else(|| format!("{mode} requires a value"))?;
    let removal = match removal {
        Removal::Rootfs { .. } => Removal::Rootfs {
            remove_lock: !keep_lock,
        },
        Removal::OverlayUpper if keep_lock => {
            return Err(format!(
                "--keep-lock cannot be used with {flag}, which leaves any lock beside the upper \
                 in place"
            ));
        }
        Removal::OverlayUpper => Removal::OverlayUpper,
    };
    Ok(Invocation::Remove { dest, map, removal })
}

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

/// The tree a removal flag names, refusing a value that names none.
///
/// Beyond [`tree_value`]'s refusal, a path with no final component, such as
/// `.`, `..` or `/`, names no tree of its own to remove from its parent, and no
/// lock file beside one. The library's removal refuses both shapes too, as
/// [`ProvisionError::RemoveDestInvalid`]; checking them here makes them usage
/// errors, reported before anything runs, as every other malformed flag value
/// is.
fn removal_target(flag: &str, value: OsString) -> Result<PathBuf, String> {
    let dest = tree_value(flag, value)?;
    if dest.file_name().is_none() {
        return Err(format!(
            "{flag}: {} names no directory of its own; name the tree itself, as in \
             /srv/roots/trixie",
            dest.display(),
        ));
    }
    Ok(dest)
}

/// Parses a `--gentoo-variants` command line, excluding the program name.
///
/// A listing reads the signed enumeration and prints it, so it takes the
/// architecture, where to read it from, and how old it may be. As with a removal
/// and an export, every other flag configures a launch that does not happen
/// here, and parsing the mode separately is what keeps that true of a flag added
/// to a launch later.
fn parse_gentoo_variants(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut architecture: Option<String> = None;
    // The primary and its backstops are separate settings here exactly as they
    // are on a provisioning command line: repeating the primary takes the last
    // value, and a backstop given alone backs the default archive rather than
    // replacing it.
    let mut mirror: Option<String> = None;
    let mut fallbacks: Vec<String> = Vec::new();
    let mut max_pointer_age: Option<Option<u64>> = None;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-variants", &arg, &mut args)? {
            architecture = Some(into_string("--gentoo-variants", value)?);
        } else if let Some(value) = mode_value("--gentoo-mirror", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror", value)?;
            mirror = Some(fetchable_mirror("--gentoo-mirror", url)?);
        } else if let Some(value) = mode_value("--gentoo-mirror-fallback", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror-fallback", value)?;
            fallbacks.push(fetchable_mirror("--gentoo-mirror-fallback", url)?);
        } else if let Some(value) = mode_value("--gentoo-max-pointer-age", &arg, &mut args)? {
            max_pointer_age = Some(parse_pointer_age(&into_string(
                "--gentoo-max-pointer-age",
                value,
            )?)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-variants",
                &[
                    "--gentoo-variants",
                    "--gentoo-mirror",
                    "--gentoo-mirror-fallback",
                    "--gentoo-max-pointer-age",
                ],
            ));
        }
    }

    // As for a removal, the caller established that the flag is present, so
    // this is a guard rather than a live path.
    let architecture =
        architecture.ok_or_else(|| "--gentoo-variants requires a value".to_string())?;
    Ok(Invocation::GentooVariants {
        architecture,
        mirror,
        fallbacks,
        max_pointer_age,
    })
}

/// Parses a `--gentoo-keyring-horizon` command line, excluding the program name.
///
/// It reads the keyring the crate vendors and nothing else, so it takes no
/// settings at all: there is no mirror to name and no network to reach.
fn parse_gentoo_keyring(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    for arg in args {
        if arg != "--gentoo-keyring-horizon" {
            return Err(mode_conflict(
                &arg,
                "--gentoo-keyring-horizon",
                &["--gentoo-keyring-horizon"],
            ));
        }
    }
    Ok(Invocation::GentooKeyring)
}

/// Parses a `--host-report` command line, excluding the program name.
///
/// The report asks the host and nothing else, so it takes no settings, only
/// how it is printed.
fn parse_host_report(args: Vec<OsString>) -> Result<Invocation, String> {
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

/// Parses a `--gentoo-packages` command line, excluding the program name.
///
/// A listing reads the binhost index and prints it, so it takes the
/// architecture, the sub-architecture tree, and where to read them from. As
/// with the other listing modes, every other flag configures a launch that does
/// not happen here.
///
/// The tree has no default, so a listing without `--gentoo-binhost` is refused
/// here, as the usage error it is, rather than by the layer once it runs.
fn parse_gentoo_packages(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut architecture: Option<String> = None;
    let mut binhost: Option<String> = None;
    let mut mirror: Option<String> = None;
    let mut fallbacks: Vec<String> = Vec::new();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-packages", &arg, &mut args)? {
            architecture = Some(into_string("--gentoo-packages", value)?);
        } else if let Some(value) = mode_value("--gentoo-binhost", &arg, &mut args)? {
            binhost = Some(into_string("--gentoo-binhost", value)?);
        } else if let Some(value) = mode_value("--gentoo-mirror", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror", value)?;
            mirror = Some(fetchable_mirror("--gentoo-mirror", url)?);
        } else if let Some(value) = mode_value("--gentoo-mirror-fallback", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror-fallback", value)?;
            fallbacks.push(fetchable_mirror("--gentoo-mirror-fallback", url)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-packages",
                &[
                    "--gentoo-packages",
                    "--gentoo-binhost",
                    "--gentoo-mirror",
                    "--gentoo-mirror-fallback",
                ],
            ));
        }
    }
    let architecture =
        architecture.ok_or_else(|| "--gentoo-packages requires a value".to_string())?;
    let binhost = binhost.ok_or_else(|| {
        "--gentoo-packages requires --gentoo-binhost to name the sub-architecture tree to list; \
         nothing signed enumerates the trees, so there is no default"
            .to_string()
    })?;
    Ok(Invocation::GentooPackages {
        architecture,
        binhost,
        mirror,
        fallbacks,
    })
}

/// Parses a `--gentoo-installed` command line, excluding the program name.
///
/// It reads a root's own package database and reaches nothing else, so it takes
/// a path and no other flag.
fn parse_gentoo_installed(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut root: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-installed", &arg, &mut args)? {
            root = Some(tree_value("--gentoo-installed", value)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-installed",
                &["--gentoo-installed"],
            ));
        }
    }
    match root {
        Some(root) => Ok(Invocation::GentooInstalled { root }),
        None => Err("--gentoo-installed requires a value".to_string()),
    }
}

/// Parses an `--export-rootfs` command line, excluding the program name.
///
/// An export takes the tree to read, where to write it, the identity map the
/// tree was written under, and the modification-time ceiling. As with a
/// removal, every other flag configures a launch that does not happen here, so
/// naming one is a usage error rather than a setting with no effect — and
/// parsing the mode separately is what keeps that true of a flag added to a
/// launch later, since the vocabulary is closed by exhaustion rather than by a
/// list kept in step by hand.
fn parse_export(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut source: Option<PathBuf> = None;
    let mut dest: Option<PathBuf> = None;
    // The map a bundled-delegate sandbox writes under, as removal defaults to.
    let mut map = IdentityMap::Subordinate;
    let mut clamp_mtime: Option<i64> = None;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--export-rootfs", &arg, &mut args)? {
            source = Some(tree_value("--export-rootfs", value)?);
        } else if let Some(value) = mode_value("--export-to", &arg, &mut args)? {
            dest = Some(PathBuf::from(value));
        } else if let Some(value) = mode_value("--identity-map", &arg, &mut args)? {
            map = parse_identity_map("--identity-map", &into_string("--identity-map", value)?)?;
        } else if let Some(value) = mode_value("--clamp-mtime", &arg, &mut args)? {
            clamp_mtime = Some(parse_epoch(
                "--clamp-mtime",
                &into_string("--clamp-mtime", value)?,
            )?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--export-rootfs",
                &[
                    "--export-rootfs",
                    "--export-to",
                    "--identity-map",
                    "--clamp-mtime",
                ],
            ));
        }
    }

    // As for a removal, the caller established that the flag is present, so
    // this is a guard rather than a live path.
    let source = source.ok_or_else(|| "--export-rootfs requires a value".to_string())?;
    Ok(Invocation::Export {
        source,
        dest,
        map,
        clamp_mtime,
    })
}

/// Parses a `--changes` invocation.
fn parse_changes(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut overlay = Overlay::new();
    let mut upper = false;
    let mut json = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--changes", &arg, &mut args)? {
            overlay = overlay.upper(tree_value("--changes", value)?);
            upper = true;
        } else if let Some(value) = mode_value("--overlay-lower", &arg, &mut args)? {
            overlay = overlay.lower(tree_value("--overlay-lower", value)?);
        } else if arg == "--json" {
            json = true;
        } else {
            return Err(mode_conflict(
                &arg,
                "--changes",
                &["--changes", "--overlay-lower", "--json"],
            ));
        }
    }
    // The caller established that the flag is present, so this is a guard
    // rather than a live path.
    if !upper {
        return Err("--changes requires a value".to_string());
    }
    if overlay.get_lowers().is_empty() {
        return Err(
            "--changes requires --overlay-lower, the lowers the run's changes are read against"
                .to_string(),
        );
    }
    Ok(Invocation::Changes { overlay, json })
}

/// Refuses an environment variable name `flag` gives that the library would
/// refuse: an empty one, or one holding `=`.
///
/// Checked as the command line is read, so a bad name is the usage error it is
/// (exit 2), rather than the library's refusal when the command is built (exit
/// 125). The rule is the library's.
fn check_env_name(flag: &str, name: &OsStr) -> Result<(), String> {
    if name.is_empty() || name.as_bytes().contains(&b'=') {
        return Err(format!(
            "{flag}: {name:?} is not a valid environment variable name (it is empty or contains \
             '=')"
        ));
    }
    Ok(())
}

/// The flags `fcage --exec` takes: the settings of a further command, each
/// spelled as a launch spells the setting it shares, and the stream it says
/// what it says on.
const EXEC_FLAGS: &[&str] = &[
    "--exec",
    "--chdir",
    "--setenv",
    "--path-lookup",
    "--no-path-lookup",
    "--stdin",
    "--timeout",
    "--kill-after",
    "--events",
];

/// Parses an `--exec` command line, excluding the program name.
///
/// The client takes a further command's settings and the command after them.
/// Every other flag configures a sandbox, which the session already holds, so
/// naming one is a usage error rather than a setting with no effect. As in a
/// launch, everything from the command on is the command's, `--help` among it.
fn parse_exec(args: Vec<OsString>) -> Result<Invocation, String> {
    let mut socket = None;
    let mut events = None;
    let mut params = session::ExecParams {
        command: events::Bytes(Vec::new()),
        args: Vec::new(),
        env: Vec::new(),
        cwd: None,
        path_lookup: None,
        stdin: session::Disposition::Passed,
        stdout: session::Disposition::Passed,
        stderr: session::Disposition::Passed,
        timeout: None,
        kill_after: None,
    };
    let mut command_line = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Invocation::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(Invocation::Version);
        }
        if arg == "--" {
            command_line.extend(args);
            break;
        }
        if let Some(value) = mode_value("--exec", &arg, &mut args)? {
            if value.is_empty() {
                return Err(
                    "--exec requires a socket, and was given an empty value, which is what an \
                     unset variable expands to"
                        .to_string(),
                );
            }
            socket = Some(PathBuf::from(value));
        } else if let Some(value) = mode_value("--chdir", &arg, &mut args)? {
            params.cwd = Some(events::Bytes(value.into_vec()));
        } else if arg == "--setenv" {
            let needs = "a name and a value";
            let name = value_for("--setenv", needs, Arity::Two, &mut args)?;
            let value = value_for("--setenv", needs, Arity::Two, &mut args)?;
            check_env_name("--setenv", &name)?;
            params.env.push((
                events::Bytes(name.into_vec()),
                events::Bytes(value.into_vec()),
            ));
        } else if arg == "--path-lookup" {
            params.path_lookup = Some(true);
        } else if arg == "--no-path-lookup" {
            params.path_lookup = Some(false);
        } else if let Some(value) = mode_value("--stdin", &arg, &mut args)? {
            params.stdin = match parse_stdin(&value)? {
                Stdio::Null => session::Disposition::Null,
                _ => session::Disposition::Passed,
            };
        } else if let Some(value) = mode_value("--timeout", &arg, &mut args)? {
            params.timeout = Some(parse_seconds("--timeout", &value)?.as_secs_f64());
        } else if let Some(value) = mode_value("--kill-after", &arg, &mut args)? {
            params.kill_after = Some(parse_seconds("--kill-after", &value)?.as_secs_f64());
        } else if let Some(value) = mode_value("--events", &arg, &mut args)? {
            events = Some(PathBuf::from(value));
        } else if arg.as_bytes().starts_with(b"-") && arg != "-" {
            return Err(mode_conflict(&arg, "--exec", EXEC_FLAGS));
        } else {
            command_line.push(arg);
            command_line.extend(args);
            break;
        }
    }
    // The caller established that the flag is present, so this is a guard
    // rather than a live path.
    let socket = socket.ok_or_else(|| "--exec requires a value".to_string())?;
    let mut command_line = command_line.into_iter();
    let command = command_line
        .next()
        .ok_or_else(|| "--exec requires a command to run in the session's sandbox".to_string())?;
    params.command = events::Bytes(command.into_vec());
    params.args = command_line
        .map(|arg| events::Bytes(arg.into_vec()))
        .collect();
    Ok(Invocation::Exec {
        call: Box::new(client::Call { socket, params }),
        events,
    })
}

/// Parses an `--apply-changes` invocation.
fn parse_apply_changes(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut overlay = Overlay::new();
    let mut upper = false;
    let mut to = None;
    let mut defaults = true;
    let mut protected = Vec::new();
    let mut only = Vec::new();
    let mut since = None;
    let mut links_leading_out = false;
    let mut json = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--apply-changes", &arg, &mut args)? {
            overlay = overlay.upper(tree_value("--apply-changes", value)?);
            upper = true;
        } else if let Some(value) = mode_value("--overlay-lower", &arg, &mut args)? {
            overlay = overlay.lower(tree_value("--overlay-lower", value)?);
        } else if let Some(value) = mode_value("--to", &arg, &mut args)? {
            to = Some(tree_value("--to", value)?);
        } else if let Some(value) = mode_value("--protect", &arg, &mut args)? {
            protected.push(Protected::path(relative_value("--protect", value)?));
        } else if let Some(value) = mode_value("--protect-name", &arg, &mut args)? {
            if value.is_empty() || value.as_bytes().contains(&b'/') {
                return Err(format!(
                    "--protect-name requires one path component, and was given {value:?}"
                ));
            }
            protected.push(Protected::name(value));
        } else if arg == "--no-protection" {
            defaults = false;
        } else if arg == "--links-leading-out" {
            links_leading_out = true;
        } else if arg == "--json" {
            json = true;
        } else if let Some(value) = mode_value("--only", &arg, &mut args)? {
            only.push(relative_value("--only", value)?);
        } else if let Some(value) = mode_value("--since", &arg, &mut args)? {
            let epoch = parse_epoch("--since", &into_string("--since", value)?)?;
            since = Some(
                u64::try_from(epoch)
                    .ok()
                    .and_then(|seconds| {
                        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
                    })
                    .ok_or_else(|| {
                        format!(
                            "--since: {epoch} is no time a run began at: it is before 1970 or \
                             past what the clock holds"
                        )
                    })?,
            );
        } else {
            return Err(mode_conflict(
                &arg,
                "--apply-changes",
                &[
                    "--apply-changes",
                    "--overlay-lower",
                    "--to",
                    "--protect",
                    "--protect-name",
                    "--no-protection",
                    "--only",
                    "--since",
                    "--links-leading-out",
                    "--json",
                ],
            ));
        }
    }
    if !upper {
        return Err("--apply-changes requires a value".to_string());
    }
    if overlay.get_lowers().is_empty() {
        return Err(
            "--apply-changes requires --overlay-lower, the lowers the run's changes \
                    are read against"
                .to_string(),
        );
    }
    let to = to.ok_or_else(|| {
        "--apply-changes requires --to, the directory the changes are written into".to_string()
    })?;
    if defaults {
        protected.splice(0..0, Protected::defaults());
    }
    Ok(Invocation::ApplyChanges {
        overlay,
        to,
        protected,
        only,
        since,
        links_leading_out,
        json,
    })
}

/// Builds the key set `keys` names, for a bootstrap targeting `architecture`.
///
/// A directory is read as `/etc/apk/keys` is: every regular file in it is a PEM
/// public key held under its own file name, which is the name a signature spells
/// its key by. The directory is read in name order so that two runs over one
/// directory report the same first failure.
fn alpine_key_set(
    flag: &str,
    keys: &AlpineKeys,
    architecture: &str,
) -> Result<AlpineKeySet, String> {
    let directory = match keys {
        AlpineKeys::Alpine => {
            return AlpineKeySet::alpine(architecture)
                .map_err(|err| format!("{flag}: {}", ErrorChain::new(&err)));
        }
        AlpineKeys::PostmarketOs => return Ok(AlpineKeySet::postmarketos()),
        AlpineKeys::Dir(directory) => directory,
    };

    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|err| {
            format!(
                "{flag}: reading {}: {}",
                directory.display(),
                ErrorChain::new(&err)
            )
        })?
        .map(|entry| {
            entry.map(|entry| entry.path()).map_err(|err| {
                format!(
                    "{flag}: reading {}: {}",
                    directory.display(),
                    ErrorChain::new(&err)
                )
            })
        })
        .collect::<Result<_, _>>()?;
    entries.sort();

    let mut set = AlpineKeySet::new();
    for path in entries {
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(format!(
                "{flag}: {} is not a usable key name; a signature names its key by exactly the \
                 file name the repository publishes it under",
                path.display(),
            ));
        };
        let pem = std::fs::read_to_string(&path).map_err(|err| {
            format!(
                "{flag}: reading {}: {}",
                path.display(),
                ErrorChain::new(&err)
            )
        })?;
        set.insert(name, &pem)
            .map_err(|err| format!("{flag}: {}", ErrorChain::new(&err)))?;
    }
    if set.is_empty() {
        return Err(format!(
            "{flag}: {} holds no keys, so nothing the repository serves could be verified",
            directory.display(),
        ));
    }
    Ok(set)
}

/// The tie to `fcage`'s lifetime a launch runs with: the command line's, else
/// the one a profile `fcage` trusts states, else on.
///
/// The tie is on by default here, unlike in the library: `fcage` waits for the
/// command and exits with it, so a sandbox that outlived the process is never
/// what a shell or a supervisor meant. Without it a SIGTERM to `fcage` —
/// `timeout(1)` is the everyday source — kills the waiter and orphans the
/// sandbox.
///
/// A default is not a setting, though, so it is applied only where nothing else
/// answers. Seeding the option with it would make every run state the tie, and
/// a profile's `stop-with-caller = false` would be overridden by a value its
/// author never wrote, leaving a documented profile key unreachable through
/// `fcage`.
///
/// A restricted profile is not among what answers: the caller passes `None`
/// for it. How long the command it confines may outlive `fcage` is the
/// caller's to decide, and a `timeout 60 fcage --restricted-profile` would
/// otherwise bound nothing.
fn stop_with_caller(flag: Option<bool>, profile: Option<bool>) -> bool {
    flag.or(profile).unwrap_or(true)
}

/// Deletes the provisioned rootfs or the overlay upper at `dest`, under the
/// identity map it was written under.
///
/// A tree a range-mapped sandbox wrote carries subordinate ownership that a
/// plain `rm -rf` cannot delete; the library re-enters the same map to remove
/// it. A failure exits 125, the code every other setup failure uses: nothing
/// ran, so there is no command status to report.
///
/// A rootfs removal's `remove_lock` carries `--keep-lock` through to the
/// library's own setting. Deleting `<dest>.lock` is right for the published
/// rootfs this command is usually named on, and a deletion outside what the
/// caller named for a `dest` that merely holds such trees, which is a
/// distinction only the caller can make. An overlay upper's removal is
/// [`Remove::overlay_upper`](ferroday_cage::provision::Remove::overlay_upper),
/// which takes the work directory the library manages beside the upper with
/// it.
fn remove_tree(dest: &Path, map: IdentityMap, removal: Removal) -> ExitCode {
    use ferroday_cage::provision::Remove;

    let remove = match removal {
        Removal::Rootfs { remove_lock } => Remove::new(dest).remove_lock(remove_lock),
        Removal::OverlayUpper => Remove::overlay_upper(dest),
    };
    match remove.identity_map(map).run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(error),
    }
}

/// Prints what a run wrote through `overlay`: one change a line, or with
/// `json` one document, [`listing::ChangeListing`].
fn list_changes(overlay: &Overlay, json: bool) -> ExitCode {
    let changes = match ChangeSet::read(overlay) {
        Ok(changes) => changes,
        Err(error) => return fail(error),
    };
    if json {
        return output::print_json(
            "the change listing",
            &listing::ChangeListing::of(changes.changes()),
        );
    }
    output::print_stdout("the change listing", |out| {
        for change in changes.changes() {
            writeln!(out, "{}", listing::change_line(change))?;
        }
        Ok(())
    })
}

/// Writes what a run wrote through `overlay` into `to`.
///
/// As text, each path written is printed on standard output, each path passed
/// over is said on standard error, and on a refusal each refused path is said
/// there with why. With `json`, all of it is one document on standard output,
/// [`listing::ApplyListing`], printed for a refusal too, and standard error
/// carries only the failure.
fn apply_changes(
    overlay: &Overlay,
    to: &Path,
    protected: Vec<Protected>,
    only: Vec<PathBuf>,
    since: Option<std::time::SystemTime>,
    links_leading_out: bool,
    json: bool,
) -> ExitCode {
    let changes = match ChangeSet::read(overlay) {
        Ok(changes) => changes,
        Err(error) => return fail(error),
    };
    let mut apply = changes.apply(to).protected(protected);
    if !only.is_empty() {
        apply = apply.filter(move |change| only.iter().any(|path| change.path().starts_with(path)));
    }
    if let Some(since) = since {
        apply = apply.since(since);
    }
    match apply.links_leading_out(links_leading_out).run() {
        Ok(report) if json => output::print_json(
            "the applied listing",
            &listing::ApplyListing::applied(&report),
        ),
        Ok(report) => {
            for skipped in report.skipped() {
                if output::say(format_args!(
                    "fcage: {skipped:?} is a named pipe, a socket or a device, and is not written"
                ))
                .is_err()
                {
                    return ExitCode::from(output::broken_pipe());
                }
            }
            output::print_stdout("the applied listing", |out| {
                for path in report.applied() {
                    writeln!(out, "{path:?}")?;
                }
                Ok(())
            })
        }
        Err(ProvisionError::ApplyRefused {
            target, refusals, ..
        }) => {
            if json {
                let printed = output::print_json(
                    "the refused listing",
                    &listing::ApplyListing::refused(&refusals),
                );
                // A reader gone, or a document that could not be written,
                // is the outcome already said.
                if printed != ExitCode::SUCCESS {
                    return printed;
                }
            } else {
                for refusal in &refusals {
                    output::report(format_args!("{}", listing::refusal_line(refusal)));
                }
            }
            fail(format_args!(
                "nothing was written to {}: {} of the changes are refused",
                target.display(),
                refusals.len(),
            ))
        }
        Err(error) => fail(error),
    }
}

/// Writes a provisioned rootfs to a tar archive, to a file or to standard
/// output.
///
/// A named destination appears complete or not at all: the library stages the
/// archive beside it and renames, so a run that fails part-way leaves whatever
/// archive was already there. Standard output has no such staging, and a
/// pipeline that consumes a partial stream is the caller's to arrange.
///
/// The terminal refusal is here rather than in the parser, so that parsing a
/// command line stays a function of the command line: whether standard output
/// is a terminal is a property of how `fcage` was invoked, not of what was
/// typed, and a parser that consulted it would answer differently under a test
/// harness than at a prompt. It is still the usage error it looks like, exit
/// code and all.
///
/// Both paths are checked before the walk begins, for the reason a launch
/// checks its rootfs before building anything: without it a typo surfaces from
/// wherever the walk happened to meet it, described in the walk's own
/// vocabulary ("while opening an entry in the exported tree"), which names the
/// step rather than the mistake.
fn export_rootfs(
    source: &Path,
    dest: Option<&Path>,
    map: IdentityMap,
    clamp_mtime: Option<i64>,
) -> ExitCode {
    use std::io::IsTerminal as _;

    if dest.is_none() && std::io::stdout().is_terminal() {
        output::report(format_args!(
            "fcage: refusing to write an archive to the terminal"
        ));
        output::report(format_args!(
            "Try '--export-to FILE', or pipe the output into a compressor."
        ));
        return ExitCode::from(USAGE);
    }

    match std::fs::metadata(source) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return fail(format_args!(
                "cannot export {}: it is not a directory",
                source.display(),
            ));
        }
        Err(error) => {
            return fail(format_args!(
                "cannot export {}: {}",
                source.display(),
                ErrorChain::new(&error),
            ));
        }
    }
    // Only a directory standing where the archive goes is refused here. Every
    // other destination failure belongs to the publish step, which stages beside
    // the destination and renames: it learns about a read-only parent or a full
    // filesystem by trying, and a check that raced it would report on a state
    // that no longer held.
    if let Some(path) = dest
        && std::fs::metadata(path).is_ok_and(|meta| meta.is_dir())
    {
        return fail(format_args!(
            "cannot write the archive to {}: it is a directory",
            path.display(),
        ));
    }

    let mut export = ferroday_cage::provision::Export::new(source).identity_map(map);
    if let Some(epoch) = clamp_mtime {
        export = export.clamp_mtime(epoch);
    }

    // To a file the library stages and renames, so a failed export leaves an
    // existing archive at the destination exactly as it found it; to standard
    // output there is nothing to stage onto, and the library buffers the writer
    // itself, so neither arm wraps it again.
    let written = match dest {
        Some(path) => export.write_to_path(path),
        None => export.write_to(std::io::stdout().lock()),
    };

    match written {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that stopped early — `fcage --export-rootfs X | head -c 512`
        // — is not a failure of the export. The conventional ending is a quiet
        // one, so it is reported as the signal a writer to a closed pipe would
        // ordinarily die of rather than as noise on stderr.
        Err(ProvisionError::Io { source, .. })
            if dest.is_none() && source.kind() == std::io::ErrorKind::BrokenPipe =>
        {
            ExitCode::from(output::broken_pipe())
        }
        Err(error) => fail(error),
    }
}

/// Provisions the root filesystem where the run asks for one, then builds and
/// runs the sandbox, mapping the outcome onto the exit status.
///
/// What `fcage` can refuse a launch for without its root filesystem is settled
/// before a provisioner runs: the provisioner's own configuration, the
/// profile and its agreement with the flags, the network stack's
/// configuration, the standard streams, and the command. A mistake in any of
/// them is then reported at once rather than after a bootstrap that took
/// minutes, and a refused run provisions nothing. The rest of the sandbox's
/// configuration is checked when the sandbox is built, over the root the
/// provisioner published.
fn run(options: Options) -> ExitCode {
    // First of all, so the run says everything of its own there.
    if let Err(code) = open_event_stream(options.events.as_deref()) {
        return code;
    }
    if options.restrict {
        return run_restricted(options);
    }
    let mut provisioner = match provisioner(&options) {
        Ok(provisioner) => provisioner,
        Err(code) => return code,
    };
    let rootfs = options.rootfs.clone();

    // A provisioning run with no command and no profile provisions and exits.
    if options.command_line.is_empty() && options.profile.is_none() && options.serve.is_none() {
        let rootfs = rootfs.as_deref().expect("checked at parse time");
        let provisioner = provisioner.as_mut().expect("checked at parse time");
        return match provision(rootfs, provisioner) {
            // The one place reuse is worth saying out loud. Everywhere else the
            // flag is a standing instruction and silence is the point -- it can
            // sit in an invocation forever and cost nothing once the tree is
            // there. But a run whose whole purpose was to provision, and which
            // provisioned nothing, exits 0 having done nothing at all, and an
            // empty directory the caller just created is indistinguishable from
            // a finished rootfs.
            Ok(Provisioned::Existing) => {
                output::report(format_args!(
                    "fcage: {} already exists, so nothing was provisioned; remove it first to \
                     provision again",
                    rootfs.display(),
                ));
                ExitCode::SUCCESS
            }
            Ok(_) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }

    let print_resolved = options.print_resolved;
    let json = options.json;
    let serve = options.serve.clone();
    let until_closed = options.serve_until_closed.clone();
    let launch = match Launch::prepare(options) {
        Ok(launch) => launch,
        Err(code) => return code,
    };
    if print_resolved {
        let around = Around {
            terminal: launch.terminal,
            timeout: launch.timeout,
            kill_after: launch.kill_after,
            relayed: launch.streams.as_ref().map(streams::Judged::relayed),
            forwards: &launch.forwards,
            stack: launch.stack_settings.as_ref(),
        };
        let added = around.table();
        return print_resolved_inputs(launch.builder, added, json);
    }
    // A session's socket is placed before anything is provisioned or started,
    // so a path it refuses costs nothing, and the input that ends it is
    // opened first, so a path that cannot be read leaves no socket behind.
    let session = match serve {
        Some(path) => match Serving::place(&path, until_closed.as_deref()) {
            Ok(serving) => Some(serving),
            Err(code) => return code,
        },
        None => None,
    };
    if let Some(provisioner) = provisioner.as_mut() {
        let rootfs = rootfs.as_deref().expect("checked at parse time");
        if let Err(code) = provision(rootfs, provisioner) {
            return code;
        }
    }
    match session {
        Some(serving) => launch.serve(serving),
        None => launch.run(),
    }
}

/// Opens the run's event stream at `path`, where `--events` names one, so the
/// run says everything of its own there. A stream that cannot be opened is
/// said on standard error, as nothing else is, and ends the run with
/// [`FAILED`].
///
/// [`FAILED`]: crate::exit::FAILED
fn open_event_stream(path: Option<&Path>) -> Result<(), ExitCode> {
    let Some(path) = path else {
        return Ok(());
    };
    output::open_events(path).map_err(|error| {
        let unread = match error.raw_os_error() {
            Some(errno) if errno == rustix::io::Errno::NXIO.raw_os_error() => {
                " (nothing reads it: a pipe needs its reader open, and a socket cannot be \
                 opened by name)"
            }
            _ => "",
        };
        fail(format_args!(
            "opening {} for the run's events{unread}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })
}

/// What `--serve` places before the sandbox starts: the socket, and the input
/// whose end ends the session, where `--serve-until-closed` names one.
struct Serving {
    socket: session::Socket,
    until_closed: Option<std::fs::File>,
}

impl Serving {
    /// Opens `until_closed` and binds the socket at `path`, refusing what
    /// either refuses with [`FAILED`].
    ///
    /// [`FAILED`]: crate::exit::FAILED
    fn place(path: &Path, until_closed: Option<&Path>) -> Result<Serving, ExitCode> {
        let until_closed = until_closed
            .map(|input| {
                session::open_until_closed(input).map_err(|error| {
                    fail(format_args!(
                        "opening {} for --serve-until-closed: {}",
                        input.display(),
                        ErrorChain::new(&error)
                    ))
                })
            })
            .transpose()?;
        let socket = session::Socket::bind(path).map_err(|fault| fail(Diagnostic(fault)))?;
        Ok(Serving {
            socket,
            until_closed,
        })
    }
}

/// A sandbox launch composed and checked, waiting only for its root
/// filesystem.
struct Launch {
    builder: CageBuilder,
    /// The native network stack, for a `--netstack` run.
    stack: Option<NetStack>,
    /// The settings that stack was built from, which `--print-resolved`
    /// prints.
    stack_settings: Option<NetStackBuilder>,
    /// Which of the stack's reports the run writes, where it writes any.
    shown: Option<netstack::Shown>,
    /// The standard streams the launch hands over, judged, or `None` where a
    /// pseudoterminal of the sandbox's own replaces all three.
    streams: Option<streams::Judged>,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    publications: Vec<(SocketAddr, u16)>,
    /// The `--forward-loopback` listeners and their targets.
    forwards: Vec<(SocketAddr, forward::Target)>,
}

impl Launch {
    /// Composes the launch `options` describe, and refuses whatever the launch
    /// would refuse that does not need the root filesystem to exist.
    ///
    /// The builder only records settings, so composing it before the root is
    /// provisioned changes nothing it does. What is checked here is what would
    /// otherwise surface after a bootstrap: the stack's configuration, the
    /// profile, the profile against the flags, the standard streams, and the
    /// command.
    fn prepare(options: Options) -> Result<Launch, ExitCode> {
        let Profile {
            mut builder,
            stack: profile_stack,
            format: profile_format,
        } = match &options.profile {
            Some(path) => load_profile(path, options.profile_restricted).map_err(fail)?,
            None => Profile {
                builder: Cage::builder(),
                stack: None,
                format: ProfileFormat::Toml,
            },
        };

        // The stack is built before the sandbox is, so a configuration it
        // refuses -- a prefix outside its range, an MTU below the floor IPv6
        // raises, an interface name the kernel would not take, both protocols
        // turned off -- is reported without a sandbox having been created and
        // torn down for it. Building it starts nothing: the pump thread is
        // `attach`'s, and the relay's signal mask has to be in place before it
        // exists. What the run writes of its reports, and which ports the
        // kernel chose, are read from the stack's settings first.
        let mut ruled = false;
        let mut publications = Vec::new();
        let mut stack_settings = None;
        let stack = if options.netstack {
            let composed = netstack_builder(&options, profile_stack.unwrap_or_default());
            ruled = !composed.get_allow().is_empty() || !composed.get_deny().is_empty();
            publications = composed.get_publications().collect();
            stack_settings = Some(composed.clone());
            Some(composed.build().map_err(fail)?)
        } else {
            if profile_stack.is_some() {
                output::say(format_args!(
                    "fcage: the profile's {} is not used: no --netstack attaches the stack it \
                     configures",
                    profile_format.netstack(),
                ))
                .map_err(|output::ReaderGone| Failure::ReaderGone.report())?;
            }
            None
        };
        // What the profile asked for, read before any flag is applied over it.
        let profile_sets_term = builder.get_envs().any(|(name, _)| name == "TERM");
        // The parse-time guards reject --netstack with --share-net or
        // --deny-net, but a profile can request either network without any CLI
        // network flag, leaving those checks blind. Reconcile against the
        // loaded profile: a stack attached to a host-network sandbox cannot
        // work, one attached to a sandbox denied the network would give it
        // one, and a forward listens on a loopback only an isolated network
        // brings up. The usage errors belong here.
        let profile_network = match (options.network, builder.get_network()) {
            (None, Network::Host) => Some("host"),
            (None, Network::None) => Some("none"),
            _ => None,
        };
        if let Some(network) = profile_network {
            for (given, flag) in [
                (options.netstack, "--netstack"),
                (!options.forwards.is_empty(), "--forward-loopback"),
            ] {
                if given {
                    return Err(usage_error(format_args!(
                        "{flag} cannot be used with a profile that sets network = \"{network}\""
                    )));
                }
            }
        }

        // The seccomp flags against the profile's own policy, which is known
        // only now. A conflict between the two is the usage error it is.
        let seccomp = compose_seccomp(
            options.seccomp,
            Joining {
                errnos: options.seccomp_errno,
                relaxed: options.seccomp_relax,
            },
            builder.get_seccomp(),
        )
        .map_err(|message| usage_error(format_args!("{message}")))?;

        if let Some(rootfs) = options.rootfs {
            builder = builder.rootfs(rootfs);
        }
        if options.empty_rootfs {
            builder = builder.empty_rootfs();
        }
        if options.host_rootfs {
            builder = builder.host_rootfs();
        }
        for path in options.reveal {
            builder = builder.reveal(path);
        }
        // An overlay root, when the run named one. Parse-time validation has
        // already established that a lower and an upper are both present and
        // that no --rootfs competes with them.
        if !options.overlay_lowers.is_empty() {
            let mut overlay = Overlay::new();
            for lower in options.overlay_lowers {
                overlay = overlay.lower(lower);
            }
            if let Some(upper) = options.overlay_upper {
                overlay = overlay.upper(upper);
            }
            if let Some(work) = options.overlay_work {
                overlay = overlay.work(work);
            }
            builder = builder.overlay(overlay);
        }
        // A command on the command line replaces a profile's as a unit, never
        // mixed with the profile's arguments.
        let mut command_line = options.command_line.into_iter();
        if let Some(command) = command_line.next() {
            builder = builder
                .clear_args()
                .command(PathBuf::from(command))
                .args(command_line);
        }
        if let Some(base) = options.base_env {
            builder = builder.base_env(base);
        }
        // Since `envs` appends (last-wins), adding the host TERM
        // unconditionally would override the profile's, so it is added only
        // when neither the profile nor --setenv sets TERM.
        let mut env = options.setenv;
        let setenv_sets_term = env.iter().any(|(key, _)| key.to_str() == Some("TERM"));
        if let Some(term) = passed_term(
            builder.get_base_env(),
            profile_sets_term || setenv_sets_term,
            std::env::var_os("TERM"),
        ) {
            env.push((OsString::from("TERM"), term));
        }
        builder = builder.envs(env);
        // One sequence, so a `--raw-mount` written between two `--bind` flags
        // is applied between them.
        builder = builder.mounts(options.mounts);
        for (resource, soft, hard) in options.rlimits {
            builder = builder.rlimit(resource, soft, hard);
        }
        if let Some(parent) = options.cgroup_parent {
            builder = builder.cgroup_parent(parent);
        }
        for limit in options.cgroup_limits {
            builder = builder.cgroup_limit(limit);
        }
        if let Some(required) = options.cgroup_required {
            builder = builder.cgroup_required(required);
        }
        if let Some(map) = options.identity_map {
            builder = builder.identity_map(map);
        }
        if let Some(identity) = options.run_as {
            builder = builder.run_as(identity);
        }
        if let Some(identity) = options.present_as {
            builder = builder.present_as(identity);
        }
        if let Some(enabled) = options.path_lookup {
            builder = builder.path_lookup(enabled);
        }
        if let Some(hostname) = options.hostname {
            builder = builder.hostname(hostname);
        }
        if let Some(chdir) = options.chdir {
            builder = builder.current_dir(chdir);
        }
        if let Some(stdin) = options.stdin {
            builder = builder.stdin(stdin);
        }
        if let Some(network) = options.network {
            builder = builder.network(network);
        }
        if let Some(isolate) = options.pid_namespace {
            builder = builder.pid_namespace(isolate);
        }
        if let Some(mount) = options.mount_proc {
            builder = builder.mount_proc(mount);
        }
        if let Some(mount) = options.mount_dev {
            builder = builder.mount_dev(mount);
        }
        if let Some(mount) = options.mount_tmp {
            builder = builder.mount_tmp(mount);
        }
        if let Some(bind) = options.resolv_conf {
            builder = builder.resolv_conf(bind);
        }
        if !options.nameservers.is_empty() {
            builder = builder.nameservers(options.nameservers.iter().copied());
        }
        if let Some(managed) = options.managed_mounts {
            builder = builder.managed_mounts(managed);
        }
        let stated = builder
            .get_stop_with_caller()
            .filter(|_| !options.profile_restricted);
        builder = builder.stop_with_caller(stop_with_caller(options.stop_with_caller, stated));
        for (path, access) in options.landlock {
            builder = builder.landlock_fs(access, path);
        }
        for (port, access) in options.landlock_net {
            builder = builder.landlock_net(access, port);
        }
        if let Some(scopes) = options.landlock_scope {
            builder = builder.landlock_scope(scopes);
        }
        if let Some(restrict) = options.landlock_resolve_unix {
            builder = builder.landlock_resolve_unix(restrict);
        }
        if let Some(policy) = seccomp {
            builder = builder.seccomp(policy);
        }
        if let Some(reports) = options.seccomp_reports {
            builder = builder.seccomp_reports(reports);
        }
        match options.caps {
            Some(CapsChoice::DropAll) => builder = builder.drop_all_capabilities(),
            Some(CapsChoice::Keep(caps)) => builder = builder.keep_capabilities(caps),
            None => {}
        }

        if let Some(stack) = &stack {
            builder = name_the_stacks_nameserver(builder, stack);
        }

        settle_command(&builder).map_err(|error| Failure::Cage(error).report())?;

        // Every launch hands the sandbox `fcage`'s own standard streams, unless
        // a terminal replaces all three, so each is judged now and any that is a
        // file is relayed once the launch starts. A terminal without the
        // network stack is driven by the library's terminal launch, which
        // takes no stream of `fcage`'s at all. A launch held at the pending
        // seam, for the stack or a forward, takes the streams in either case.
        // A session's sandbox takes none of `fcage`'s streams: its init runs on
        // none, and each exec names its own.
        let streams = if options.serve.is_some()
            || (options.terminal && stack.is_none() && options.forwards.is_empty())
        {
            None
        } else {
            Some(judge_streams(&builder, &CAGE_STREAMS, options.terminal)?)
        };

        Ok(Launch {
            builder,
            stack,
            stack_settings,
            shown: netstack::Shown::of(options.netstack_log, ruled),
            streams,
            terminal: options.terminal,
            timeout: options.timeout,
            kill_after: options.kill_after,
            publications,
            forwards: options.forwards,
        })
    }

    /// Starts the launch's stream relays, builds the sandbox, and runs it.
    fn run(self) -> ExitCode {
        let Launch {
            builder,
            stack,
            stack_settings: _,
            shown,
            streams,
            terminal,
            timeout,
            kill_after,
            publications,
            forwards,
        } = self;
        let Some(judged) = streams else {
            return run_on_a_terminal(builder, timeout, kill_after);
        };
        let (builder, relay) = match route_streams(builder, judged, &CAGE_STREAMS) {
            Ok(routed) => routed,
            Err(code) => return code,
        };
        if stack.is_some() || !forwards.is_empty() {
            return run_pending(
                builder,
                stack,
                shown,
                &publications,
                forwards,
                terminal,
                timeout,
                kill_after,
                relay,
            );
        }
        let outcome = start(builder, Cage::spawn).and_then(|running| {
            Ok(supervise(running, |running| {
                wait_with_deadline(running, timeout, kill_after)
            })?)
        });
        finish(relay, outcome)
    }

    /// Starts the sandbox with no command, attaches what a launch attaches,
    /// and serves further commands in it on the socket `serving` placed until
    /// the session ends: `--serve`.
    ///
    /// Says `serving` once the socket listens, which is the session's
    /// readiness, and `ended` last, once the sandbox has ended and the socket
    /// is gone. A session that ended as asked exits 0, and one whose sandbox
    /// ended on its own exits as its init did.
    fn serve(self, serving: Serving) -> ExitCode {
        let Launch {
            builder,
            stack,
            shown,
            kill_after,
            publications,
            forwards,
            ..
        } = self;
        let Serving {
            mut socket,
            until_closed,
        } = serving;
        // Blocked before any thread of the run's exists, so each inherits the
        // mask and a signal that ends the session reaches the session's poll
        // rather than ending `fcage` with the socket left behind.
        let signals = match Signals::install() {
            Ok(signals) => signals,
            Err(error) => return fail(error),
        };
        let path_lookup = builder.get_path_lookup();
        let pending = match start(builder, Cage::start_pending) {
            Ok(pending) => pending,
            Err(failure) => return failure.report(),
        };
        let handle = match stack.map(|stack| stack.attach(&pending)).transpose() {
            Ok(handle) => handle,
            Err(error) => return fail(error),
        };
        let mut beside = Beside {
            handle,
            ..Beside::default()
        };
        // The session's own reports, a refused connection among them, go
        // through the run's reports thread as the forwards' do, so the session
        // never waits on their reader.
        let reporter = beside
            .start_forwards_and_reports(&pending, forwards, shown)
            .and_then(|()| beside.reporter());
        let reporter = match reporter {
            Ok(reporter) => reporter,
            Err(failure) => {
                drop(pending);
                let _ = beside.stop();
                return failure.report();
            }
        };
        let published = beside
            .handle
            .as_ref()
            .map_or_else(Vec::new, |handle| handle.published().to_vec());
        for ((requested, guest_port), bound) in publications.iter().zip(published) {
            if output::say_event(&Event::published(*guest_port, bound, requested.port() == 0))
                .is_err()
            {
                drop(pending);
                let _ = beside.stop();
                return Failure::ReaderGone.report();
            }
        }
        let mut sandbox = match pending.proceed() {
            Ok(sandbox) => sandbox,
            Err(error) => {
                let _ = beside.stop();
                return Failure::from(error).report();
            }
        };
        let listener = match socket.listen() {
            Ok(listener) => listener,
            Err(error) => {
                let _ = sandbox.kill();
                let _ = sandbox.wait();
                let _ = beside.stop();
                return fail(format_args!(
                    "listening on {}: {}",
                    socket.path().display(),
                    ErrorChain::new(&error)
                ));
            }
        };
        // Said once the socket listens: a program waiting for this connects
        // and is served. A reader that has gone is told nothing more, so the
        // session ends before it serves anyone.
        if output::say_event(&Event::serving(socket.path(), sandbox.pid())).is_err() {
            drop(listener);
            let _ = sandbox.kill();
            let _ = sandbox.wait();
            let _ = beside.stop();
            return Failure::ReaderGone.report();
        }
        let session = session::Session::new(
            sandbox,
            listener,
            &signals,
            until_closed,
            reporter,
            kill_after,
            path_lookup,
        );
        let outcome = session.run();
        let stopped = beside.stop();
        // The socket goes before the session says it ended, so a program that
        // reads `ended` finds the path free.
        drop(socket);
        if let Err(error) = stopped {
            output::report(format_args!(
                "fcage: the network stack did not stop cleanly: {}",
                ErrorChain::new(&error)
            ));
        }
        match outcome {
            Ok(reason) => {
                let code = match reason {
                    EndReason::SandboxEnded(status) => status.shell_code(),
                    EndReason::Stop | EndReason::Signal(_) | EndReason::Closed => 0,
                };
                output::report_event(&Event::ended(reason, code));
                ExitCode::from(code)
            }
            Err(fault) => fail(Diagnostic(fault)),
        }
    }
}

/// A launch builder as [`start`] drives one: [`CageBuilder`] or
/// [`RestrictionBuilder`], built, and asked what the build records.
trait Launcher {
    /// What the builder builds: a [`Cage`] or a [`Restriction`].
    type Built;

    /// Builds the launch.
    fn build(self) -> Result<Self::Built, Error>;

    /// What the build resolved its inputs to.
    fn resolved_inputs(built: &Self::Built) -> ResolvedInputs;
}

impl Launcher for CageBuilder {
    type Built = Cage;

    fn build(self) -> Result<Cage, Error> {
        CageBuilder::build(self)
    }

    fn resolved_inputs(built: &Cage) -> ResolvedInputs {
        built.resolved_inputs()
    }
}

impl Launcher for RestrictionBuilder {
    type Built = Restriction;

    fn build(self) -> Result<Restriction, Error> {
        RestrictionBuilder::build(self)
    }

    fn resolved_inputs(built: &Restriction) -> ResolvedInputs {
        built.resolved_inputs()
    }
}

/// Builds a launch and prints the inputs it resolves to, as TOML, without
/// starting it: `--print-resolved`.
///
/// With `json`, the same document is printed as JSON: the inputs' tables are
/// rendered through TOML's, so its keys are the TOML document's, and `around`
/// is its `fcage` member.
fn print_resolved_inputs<B: Launcher>(builder: B, around: toml::Table, json: bool) -> ExitCode {
    let built = match builder.build() {
        Ok(built) => built,
        Err(error) => return fail(error),
    };
    if json {
        let mut document = match toml::Table::try_from(B::resolved_inputs(&built)) {
            Ok(document) => document,
            Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
        };
        document.insert("fcage".to_string(), around.into());
        return output::print_json("the resolved inputs", &document);
    }
    let mut fcage = toml::Table::new();
    fcage.insert("fcage".to_string(), around.into());
    let rendered = toml::to_string(&B::resolved_inputs(&built))
        .and_then(|inputs| Ok(format!("{inputs}\n{}", toml::to_string(&fcage)?)));
    let text = match rendered {
        Ok(text) => text,
        Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
    };
    output::print_stdout("the resolved inputs", |out| out.write_all(text.as_bytes()))
}

/// What `fcage` adds around the sandbox or the restriction a run builds,
/// which the library's resolved inputs cannot record: `--print-resolved`
/// prints it as an `[fcage]` table after them.
struct Around<'a> {
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    /// The standard streams relayed through a pipe of `fcage`'s, where they
    /// were judged: a terminal of the sandbox's own replaces all three.
    relayed: Option<Vec<&'static str>>,
    forwards: &'a [(SocketAddr, forward::Target)],
    /// The network stack's settings, in a profile's `[netstack]` format.
    stack: Option<&'a NetStackBuilder>,
}

impl Around<'_> {
    /// The `[fcage]` table: the terminal, the timeout and the grace before
    /// the kill, the relayed streams, each forward's listener and target, and
    /// the network stack's settings as a table of their own, its rules and
    /// publications among them.
    fn table(&self) -> toml::Table {
        let mut table = toml::Table::new();
        table.insert("terminal".to_string(), self.terminal.into());
        if let Some(timeout) = self.timeout {
            table.insert("timeout".to_string(), timeout.as_secs_f64().into());
            table.insert(
                "kill-after".to_string(),
                self.kill_after.as_secs_f64().into(),
            );
        }
        if let Some(relayed) = &self.relayed {
            let relayed: toml::value::Array = relayed.iter().map(|&name| name.into()).collect();
            table.insert("relayed".to_string(), relayed.into());
        }
        let forwards: toml::value::Array = self
            .forwards
            .iter()
            .map(|(listen, target)| {
                let mut forward = toml::Table::new();
                forward.insert("listen".to_string(), listen.to_string().into());
                forward.insert("target".to_string(), target.to_string().into());
                forward.into()
            })
            .collect();
        table.insert("forwards".to_string(), forwards.into());
        if let Some(stack) = self.stack
            && let Ok(toml::Value::Table(stack)) = toml::Value::try_from(stack)
        {
            table.insert(NETSTACK_TABLE.to_string(), stack.into());
        }
        table
    }
}

/// Prints what this host offers a sandbox, as TOML, or with `json` the same
/// document as JSON: `--host-report`.
///
/// Each facility is a table of its own, so a reader asks for the one it needs
/// and a facility added later adds a table. A facility a launch can be refused
/// carries `available`, and a `reason` where it is not; the reason is the
/// library's own description of the blocker.
fn host_report(json: bool) -> ExitCode {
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

/// Builds a launch, says on standard error what the build leaves unapplied,
/// and starts it with `spawn`.
///
/// Every launch `fcage` makes passes through here, whichever builder it is and
/// however it starts: plain, on a terminal, or held at the pending seam. What a
/// build records as unapplied is therefore said on every path, rather than on
/// the paths that remember to say it. A reader of the notice that has gone
/// stops the launch before anything is started.
fn start<B: Launcher, T>(
    builder: B,
    spawn: impl FnOnce(&B::Built) -> Result<T, Error>,
) -> Result<T, Failure> {
    let built = builder.build()?;
    say_unapplied_cgroup(&B::resolved_inputs(&built))
        .map_err(|output::ReaderGone| Failure::ReaderGone)?;
    Ok(spawn(&built)?)
}

/// Refuses the command `builder` would run where its build would, without the
/// root filesystem the build needs.
///
/// The command's rule is the library's: an absolute path, or a bare name that
/// path lookup finds a `PATH` entry to search. It asks nothing of the root, and
/// a build checks it before it reads one, so a launch of this command alone over
/// an empty root, under the same environment and lookup, is refused for it
/// exactly where the real build would be. An empty root creates nothing on the
/// host, so building one has no effect outside this process.
fn settle_command(builder: &CageBuilder) -> Result<(), Error> {
    let Some(command) = builder.get_command() else {
        // No command at all is the build's own refusal, which it makes the same
        // way here.
        return Cage::builder().empty_rootfs().build().map(drop);
    };
    Cage::builder()
        .empty_rootfs()
        .command(command)
        .args(builder.get_args())
        .base_env(builder.get_base_env())
        .envs(builder.get_envs())
        .path_lookup(builder.get_path_lookup())
        .build()
        .map(drop)
}

/// The host's `TERM`, where a launch passes it to the command.
///
/// It passes through so an interactive command works at a prompt, as a
/// fallback beneath the base environment: `named` says a profile or `--setenv`
/// gives TERM a value of its own, which wins. A run without the base
/// environment asked for exactly the variables it names, so it gets none, and
/// a run meant to be hermetic does not vary with the caller's terminal.
fn passed_term(base_env: bool, named: bool, host: Option<OsString>) -> Option<OsString> {
    host.filter(|_| base_env && !named)
}

/// A launch builder's three standard-stream settings, in stream order: the
/// getter that reads each and the setter that replaces it.
///
/// [`CageBuilder`] and [`RestrictionBuilder`] spell the three alike, so one
/// wiring serves both.
struct StreamSettings<B> {
    /// Each stream's disposition as the builder holds it.
    get: [fn(&B) -> &Stdio; 3],
    /// Each stream's setter.
    set: [fn(B, Stdio) -> B; 3],
}

/// [`CageBuilder`]'s three standard-stream settings.
const CAGE_STREAMS: StreamSettings<CageBuilder> = StreamSettings {
    get: [
        CageBuilder::get_stdin,
        CageBuilder::get_stdout,
        CageBuilder::get_stderr,
    ],
    set: [CageBuilder::stdin, CageBuilder::stdout, CageBuilder::stderr],
};

/// [`RestrictionBuilder`]'s three standard-stream settings.
const RESTRICTION_STREAMS: StreamSettings<RestrictionBuilder> = StreamSettings {
    get: [
        RestrictionBuilder::get_stdin,
        RestrictionBuilder::get_stdout,
        RestrictionBuilder::get_stderr,
    ],
    set: [
        RestrictionBuilder::stdin,
        RestrictionBuilder::stdout,
        RestrictionBuilder::stderr,
    ],
};

/// Judges `fcage`'s standard streams for a launch, starting nothing.
///
/// A stream the builder leaves inherited is handed over as `fcage` holds it,
/// unless `terminal` says a pseudoterminal replaces all three. The builder is
/// asked rather than the flags, so a profile's stream settings count exactly as
/// `--stdin` does. A refused stream is reported here and ends the run with
/// [`FAILED`] before anything is provisioned or launched.
///
/// [`FAILED`]: crate::exit::FAILED
fn judge_streams<B>(
    builder: &B,
    streams: &StreamSettings<B>,
    terminal: bool,
) -> Result<streams::Judged, ExitCode> {
    let inherited = if terminal {
        [false; 3]
    } else {
        streams
            .get
            .map(|get| matches!(get(builder), Stdio::Inherit))
    };
    streams::Judged::streams(inherited).map_err(fail)
}

/// Starts the relays a judgement calls for, and routes each relayed stream of
/// `builder` through its relay. A relay that cannot start is reported here and
/// ends the run with [`FAILED`] before anything is launched.
///
/// [`FAILED`]: crate::exit::FAILED
fn route_streams<B>(
    builder: B,
    judged: streams::Judged,
    streams: &StreamSettings<B>,
) -> Result<(B, streams::StreamRelay), ExitCode> {
    let mut relay = judged.start().map_err(fail)?;
    let mut builder = builder;
    for (replacement, set) in relay.take_replacements().into_iter().zip(streams.set) {
        if let Some(fd) = replacement {
            builder = set(builder, Stdio::from_fd(fd));
        }
    }
    Ok((builder, relay))
}

/// Runs a sandbox on a pseudoterminal of its own and relays the caller's
/// terminal to it.
///
/// The signals the relay reads are blocked first, before anything else the run
/// may start, so no thread of this process is left able to take one; raw mode is
/// entered last, inside the relay, so every failure up to that point leaves the
/// caller's terminal untouched.
fn run_on_a_terminal(
    builder: CageBuilder,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> ExitCode {
    let signals = match terminal::HeldSignals::install() {
        Ok(signals) => signals,
        Err(error) => return conclude(Err(error.into())),
    };
    let launched = start(builder, |cage| {
        cage.spawn_terminal(&terminal::terminal_for_caller())
    });
    let (running, pty) = match launched {
        Ok(launched) => launched,
        Err(failure) => return conclude(Err(failure)),
    };
    conclude(
        supervise(running, |running| {
            terminal::relay(running, pty, signals, timeout, kill_after)
        })
        .map_err(Failure::from),
    )
}

/// Composes the native network stack a `--netstack` run attaches: the
/// `--netstack-*` flags over `base`, the stack a profile's `[netstack]` table
/// configures or the library's defaults.
///
/// As every flag composes with a profile, the rules, the loopback ports and the
/// publications extend the table's lists, and each other flag replaces the
/// setting it names.
fn netstack_builder(options: &Options, base: NetStackBuilder) -> NetStackBuilder {
    let mut stack = base;
    if let Some(enabled) = options.netstack_ipv4 {
        stack = stack.ipv4(enabled);
    }
    if let Some(enabled) = options.netstack_ipv6 {
        stack = stack.ipv6(enabled);
    }
    if let Some(enabled) = options.netstack_host_loopback {
        stack = stack.host_loopback(enabled);
    }
    if let Some(enabled) = options.netstack_nameserver {
        stack = stack.nameserver(enabled);
    }
    if let Some(upstream) = options.netstack_upstream {
        stack = stack.upstream(upstream);
    }
    for port in &options.netstack_host_ports {
        stack = stack.host_loopback_port(*port);
    }
    for (host, guest_port) in &options.netstack_publish {
        stack = stack.publish(*host, *guest_port);
    }
    for rule in &options.netstack_allow {
        stack = stack.allow(rule.clone());
    }
    for rule in &options.netstack_deny {
        stack = stack.deny(rule.clone());
    }
    if let Some((network, prefix_len)) = options.netstack_cidr {
        stack = stack.ipv4_cidr(network, prefix_len);
    }
    if let Some((network, prefix_len)) = options.netstack_cidr6 {
        stack = stack.ipv6_cidr(network, prefix_len);
    }
    if let Some(name) = &options.netstack_interface {
        stack = stack.interface(name);
    }
    if let Some(mtu) = options.netstack_mtu {
        stack = stack.mtu(mtu);
    }
    stack
}

/// Builds and runs a sandbox held at the pending seam: build, hold the command,
/// attach the native network stack and make the `--forward-loopback`
/// listeners, then release it, so the network and the listeners are up before
/// the command's first instruction.
///
/// `shown` is which of the stack's reports the run writes, where it writes any.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one launch, each a field of `Launch`, which hands them over whole"
)]
fn run_pending(
    builder: CageBuilder,
    stack: Option<NetStack>,
    shown: Option<netstack::Shown>,
    publications: &[(SocketAddr, u16)],
    forwards: Vec<(SocketAddr, forward::Target)>,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    relay: streams::StreamRelay,
) -> ExitCode {
    // Blocked before the stack's own thread and the forwards' exist, so those
    // threads inherit the mask and no process-directed signal can be delivered
    // behind the relay's back. Nothing is allocated for a run without a
    // terminal.
    let signals = if terminal {
        match terminal::HeldSignals::install() {
            Ok(signals) => Some(signals),
            Err(error) => return finish(relay, Err(error.into())),
        }
    } else {
        None
    };
    // Hold the command at the gate, attach the stack to the sandbox's
    // namespace and make the listeners on its loopback, then release the
    // command. A failure drops the pending launch, which tears the sandbox
    // down.
    //
    // With a terminal, the primary comes back here rather than out of
    // `proceed`: the sandbox allocates the pseudoterminal and sends its primary
    // before the command reaches the gate, so the stack is attached with the
    // primary already in hand.
    let held = start(builder, |cage| {
        if terminal {
            cage.spawn_pending_terminal(&terminal::terminal_for_caller())
                .map(|(pending, pty)| (pending, Some(pty)))
        } else {
            cage.spawn_pending().map(|pending| (pending, None))
        }
    });
    let (pending, pty) = match held {
        Ok(held) => held,
        Err(failure) => return finish(relay, Err(failure)),
    };
    let handle = match stack.map(|stack| stack.attach(&pending)).transpose() {
        Ok(handle) => handle,
        Err(error) => return finish(relay, Err(Failure::Fcage(error.into()))),
    };
    let mut beside = Beside {
        handle,
        ..Beside::default()
    };
    if let Err(failure) = beside.start_forwards_and_reports(&pending, forwards, shown) {
        drop(pending);
        let _ = beside.stop();
        return finish(relay, Err(failure));
    }
    // A publication that left the port to the kernel is useless until the
    // caller knows which one it got, so standard error says that one; an event
    // stream says every one. Said before the command is released, and before a
    // terminal session takes the caller's terminal into raw mode. A reader
    // that has gone is told nothing, so the command is not released: dropping
    // the pending launch tears the sandbox down, and the stack stops with it.
    let published = beside
        .handle
        .as_ref()
        .map_or_else(Vec::new, |handle| handle.published().to_vec());
    for ((requested, guest_port), bound) in publications.iter().zip(published) {
        if output::say_event(&Event::published(*guest_port, bound, requested.port() == 0)).is_err()
        {
            drop(pending);
            // A stack that does not stop cleanly has nowhere left to say so.
            let _ = beside.stop();
            return finish(relay, Err(Failure::ReaderGone));
        }
    }
    let running = match pending.proceed() {
        Ok(running) => running,
        Err(error) => {
            let _ = beside.stop();
            return finish(relay, Err(error.into()));
        }
    };

    // The relay when a terminal was allocated, the plain wait otherwise. Both
    // return the same outcome; only the driving differs.
    let outcome = supervise(running, |running| match (pty, signals) {
        (Some(pty), Some(signals)) => {
            terminal::relay(running, pty, signals, timeout, kill_after).map_err(Failure::from)
        }
        _ => wait_with_deadline(running, timeout, kill_after).map_err(Failure::from),
    });
    let stopped = beside.stop();
    let undelivered = settle(relay);
    // Printed after the stream relays have delivered the command's output, so
    // it lands after that output, and after the terminal relay has restored the
    // caller's terminal, so it is not stair-stepped.
    if let Err(error) = stopped {
        output::report(format_args!(
            "fcage: the network stack did not stop cleanly: {}",
            ErrorChain::new(&error)
        ));
    }
    settled_code(outcome, &undelivered)
}

/// What a run held at the pending seam starts beside the sandbox: the native
/// network stack, the forwards, and the threads that write their reports.
#[derive(Default)]
struct Beside {
    /// The attached stack.
    handle: Option<NetStackHandle>,
    /// The `--forward-loopback` forwards.
    forwards: Option<forward::Forwards>,
    /// The thread handing on the stack's reports, where the run writes any.
    stack_reports: Option<netstack::StackReports>,
    /// The thread every report of the run's goes through to standard error,
    /// where the run writes any.
    reports: Option<output::Reports>,
}

impl Beside {
    /// Starts the forwards `wanted` names and the reporting the run asks for:
    /// the stack's reports `shown` selects, and the thread both write through.
    ///
    /// A failure is the run's, and leaves what had started for
    /// [`stop`](Self::stop).
    fn start_forwards_and_reports(
        &mut self,
        pending: &Pending<'_>,
        wanted: Vec<(SocketAddr, forward::Target)>,
        shown: Option<netstack::Shown>,
    ) -> Result<(), Failure> {
        let shown = shown.filter(|_| self.handle.is_some());
        if wanted.is_empty() && shown.is_none() {
            return Ok(());
        }
        let reporter = self.reporter()?;
        if let (Some(shown), Some(handle)) = (shown, self.handle.as_mut()) {
            let taken = handle
                .take_reports()
                .expect("a handle just attached still holds its reports");
            let started =
                netstack::StackReports::start(taken, shown, reporter.clone()).map_err(|err| {
                    Failure::Fcage(
                        format!(
                            "starting the thread that writes the network stack's reports: {}",
                            ErrorChain::new(&err)
                        )
                        .into(),
                    )
                })?;
            self.stack_reports = Some(started);
        }
        if !wanted.is_empty() {
            self.forwards = Some(forward::Forwards::start(pending, wanted, &reporter)?);
        }
        Ok(())
    }

    /// A reporter writing through the run's reports thread, which this starts
    /// where nothing has yet.
    fn reporter(&mut self) -> Result<output::Reporter, Failure> {
        if let Some(reports) = &self.reports {
            return Ok(reports.reporter());
        }
        let reports = output::Reports::start().map_err(|err| {
            Failure::Fcage(
                format!(
                    "starting the thread that writes the run's reports: {}",
                    ErrorChain::new(&err)
                )
                .into(),
            )
        })?;
        Ok(self.reports.insert(reports).reporter())
    }

    /// Stops what started, once the sandbox is gone or was never released: the
    /// forwards first, since nothing reaches their listeners without the
    /// sandbox, then the stack, and then the reports, once every report of
    /// both is written. So `fcage`'s own last lines follow them.
    ///
    /// A stack that does not stop cleanly is returned rather than reported: it
    /// loses no data, so it is a warning rather than the run's outcome, for the
    /// caller to print once the stream relays have delivered the command's
    /// output.
    fn stop(self) -> Result<(), NetStackError> {
        if let Some(forwards) = self.forwards {
            forwards.stop();
        }
        let stopped = self.handle.map(NetStackHandle::stop).transpose();
        if let Some(stack_reports) = self.stack_reports {
            stack_reports.finish();
        }
        if let Some(reports) = self.reports {
            reports.finish();
        }
        stopped.map(|_| ())
    }
}

/// Names the native stack's nameserver in the sandbox's `resolv.conf`, so the
/// sandbox resolves through the stack.
///
/// Nothing is named where the run opts out of the managed `resolv.conf`, names
/// nameservers of its own, or mounts something of its own at the file.
/// `--no-managed-mounts` opts out as surely as `--no-resolv-conf` does: its
/// promise is that the sandbox carries exactly the mounts the command line
/// names, and this would be one it does not. The builder is asked rather than
/// the flags, so a profile setting either toggle, or naming nameservers,
/// governs this as the matching flag does; all of them are applied first. A
/// stack whose nameserver is off names none, and the sandbox keeps the
/// `resolv.conf` its root ships.
fn name_the_stacks_nameserver(builder: CageBuilder, stack: &NetStack) -> CageBuilder {
    if builder.get_nameservers().is_empty() && builder.get_resolv_conf() {
        builder.nameservers(stack.nameservers())
    } else {
        builder
    }
}

/// The port a `resolv.conf` nameserver is queried on: `resolv.conf` names no
/// port, and the resolver always asks 53.
const DNS_PORT: u16 = 53;

/// Builds and runs a restriction — the --restrict mode — mapping the outcome
/// onto the exit status exactly as the sandbox path does.
fn run_restricted(mut options: Options) -> ExitCode {
    if let Err(code) = withhold_from_restricted_command() {
        return code;
    }
    let builder = match restriction_builder(&mut options) {
        Ok(builder) => builder,
        Err(message) => return usage_error(format_args!("{message}")),
    };
    if options.print_resolved {
        let relayed = if options.terminal {
            None
        } else {
            match judge_streams(&builder, &RESTRICTION_STREAMS, false) {
                Ok(judged) => Some(judged.relayed()),
                Err(code) => return code,
            }
        };
        let around = Around {
            terminal: options.terminal,
            timeout: options.timeout,
            kill_after: options.kill_after,
            relayed,
            forwards: &[],
            stack: None,
        };
        return print_resolved_inputs(builder, around.table(), options.json);
    }

    if options.terminal {
        // The restriction's terminal comes from the host's own /dev/ptmx, the
        // one its command sees, so the fallback gets the same interactive
        // story a cage does.
        let signals = match terminal::HeldSignals::install() {
            Ok(signals) => signals,
            Err(error) => return conclude(Err(error.into())),
        };
        let launched = start(builder, |restriction| {
            restriction.spawn_terminal(&terminal::terminal_for_caller())
        });
        let (running, pty) = match launched {
            Ok(launched) => launched,
            Err(failure) => return conclude(Err(failure)),
        };
        return conclude(
            supervise(running, |running| {
                terminal::relay(running, pty, signals, options.timeout, options.kill_after)
            })
            .map_err(Failure::from),
        );
    }

    // As for a sandbox: each stream is judged, and one that is a file is relayed
    // rather than handed over.
    let relayed = judge_streams(&builder, &RESTRICTION_STREAMS, false)
        .and_then(|judged| route_streams(builder, judged, &RESTRICTION_STREAMS));
    let (builder, relay) = match relayed {
        Ok(relayed) => relayed,
        Err(code) => return code,
    };
    let outcome = start(builder, Restriction::spawn).and_then(|running| {
        Ok(supervise(running, |running| {
            wait_with_deadline(running, options.timeout, options.kill_after)
        })?)
    });
    finish(relay, outcome)
}

/// The restriction a `--restrict` launch runs: what the restriction's flags set
/// in `options`, taken out of it and given to a builder.
///
/// What the launch applies around the restriction rather than to it stays in
/// `options`: the terminal, the timeout and the delay before a kill. Split from
/// [`run_restricted`] so a test holds every flag a restriction takes to what
/// reaches its builder.
fn restriction_builder(options: &mut Options) -> Result<RestrictionBuilder, String> {
    // The seccomp flags have no profile beneath them here, so an errno joins
    // the policy the flags assembled, the curated roster among them, or with
    // none denies only what it names.
    let seccomp = compose_seccomp(
        options.seccomp.take(),
        Joining {
            errnos: std::mem::take(&mut options.seccomp_errno),
            relaxed: std::mem::take(&mut options.seccomp_relax),
        },
        None,
    )?;
    let mut builder = Restriction::builder();
    let mut command_line = std::mem::take(&mut options.command_line).into_iter();
    if let Some(command) = command_line.next() {
        builder = builder.command(PathBuf::from(command)).args(command_line);
    }
    if let Some(base) = options.base_env {
        builder = builder.base_env(base);
    }
    // Set first, so a --setenv TERM overrides it. A launch appends it instead,
    // and only where nothing names TERM, since a profile's TERM is in its
    // builder before any flag. A restriction takes no profile, so the order
    // alone settles it, and the composed environment is the same either way.
    let mut env = std::mem::take(&mut options.setenv);
    if let Some(term) = passed_term(builder.get_base_env(), false, std::env::var_os("TERM")) {
        env.insert(0, (OsString::from("TERM"), term));
    }
    builder = builder.envs(env);
    if let Some(chdir) = options.chdir.take() {
        builder = builder.current_dir(chdir);
    }
    if let Some(stdin) = options.stdin.take() {
        builder = builder.stdin(stdin);
    }
    for (resource, soft, hard) in std::mem::take(&mut options.rlimits) {
        builder = builder.rlimit(resource, soft, hard);
    }
    if let Some(parent) = options.cgroup_parent.take() {
        builder = builder.cgroup_parent(parent);
    }
    for limit in std::mem::take(&mut options.cgroup_limits) {
        builder = builder.cgroup_limit(limit);
    }
    if let Some(required) = options.cgroup_required {
        builder = builder.cgroup_required(required);
    }
    builder = builder.stop_with_caller(stop_with_caller(options.stop_with_caller, None));
    for (path, access) in std::mem::take(&mut options.landlock) {
        builder = builder.landlock_fs(access, path);
    }
    for (port, access) in std::mem::take(&mut options.landlock_net) {
        builder = builder.landlock_net(access, port);
    }
    if let Some(scopes) = options.landlock_scope.take() {
        builder = builder.landlock_scope(scopes);
    }
    if let Some(restrict) = options.landlock_resolve_unix {
        builder = builder.landlock_resolve_unix(restrict);
    }
    if let Some(policy) = seccomp {
        builder = builder.seccomp(policy);
    }
    if let Some(reports) = options.seccomp_reports {
        builder = builder.seccomp_reports(reports);
    }
    Ok(builder)
}

/// Says on standard error that the cgroup limits are not applied, where the
/// launch runs without them: they are not required, and no parent is named to
/// apply them beneath.
///
/// The record a build resolves to reports the limits as unapplied; this is
/// where a reader of `fcage`'s output learns it. [`start`] says it for every
/// launch.
fn say_unapplied_cgroup(inputs: &ResolvedInputs) -> Result<(), output::ReaderGone> {
    match &inputs.cgroup {
        Some(ResolvedCgroup::NotApplied { .. }) => output::say(format_args!(
            "fcage: the cgroup limits are not applied: they are not required, and no \
             --cgroup-parent names a parent to apply them beneath"
        )),
        _ => Ok(()),
    }
}

/// Makes `fcage` non-dumpable for the rest of its life, ahead of a restricted
/// launch.
///
/// A restricted command runs beside `fcage`, as the same user and in the
/// host's user and PID namespaces. Reading another process's descriptors
/// through `/proc/<pid>/fd` is a ptrace read, which the kernel grants such a
/// process over a dumpable one, so the command could reopen whatever `fcage`
/// holds: the file a relayed stream copies, or the terminal a `--terminal` run
/// relays. A Landlock domain refuses that read on its own, and a seccomp-only
/// restriction does not. A non-dumpable process answers it only to a holder of
/// `CAP_SYS_PTRACE`.
///
/// The launch's own processes fork from `fcage` after this and inherit the
/// flag, which covers their copies of `fcage`'s descriptors as well. The
/// command's `execve` sets its own flag afresh.
///
/// A sandbox needs none of this, and its launch could not survive it. The
/// sandbox's command runs in a user namespace below `fcage`'s, and a ptrace read
/// of a process outside that namespace takes `CAP_SYS_PTRACE` in the target's.
/// And a non-dumpable process's identity map files belong to root, which
/// neither the launch stage writing its own map nor a `newuidmap` holding only
/// `CAP_SETUID` can open.
fn withhold_from_restricted_command() -> Result<(), ExitCode> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).map_err(
        |errno| {
            fail(format_args!(
                "cannot withhold fcage's descriptors from a restricted command: {}",
                ErrorChain::new(&std::io::Error::from(errno)),
            ))
        },
    )
}

/// Waits a released command out through `wait`: says that it started, and
/// writes the seccomp filter's refusals while `wait` runs.
fn supervise<'obs, T>(running: Running<'obs>, wait: impl FnOnce(Running<'obs>) -> T) -> T {
    output::report_event(&Event::started(running.pid()));
    seccomp::writing_refusals(running, wait)
}

/// Waits a launch out under the optional deadline, escalating as
/// [`Escalation`] says. An [`Ended`] with no status means the deadline fired.
///
/// The blocking half of the two waits `fcage` has; the terminal relay drives
/// the same escalation from its poll loop.
fn wait_with_deadline(
    mut running: Running<'_>,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> Result<Ended, Error> {
    let mut escalation = Escalation::new(timeout, kill_after);
    let status = loop {
        // No deadline left: either none was asked for, or the escalation has
        // run its course and only the outcome is outstanding.
        let Some(deadline) = escalation.deadline() else {
            break running.wait()?;
        };
        match running.wait_deadline(deadline)? {
            Some(status) => break status,
            None => escalation.expire(&mut running)?,
        }
    };
    Ok(Ended {
        status: escalation.outcome(status),
        usage: running.usage(),
    })
}

/// Reads the plan document a `--*-plan` or `--*-pin` flag names and parses it
/// with `parse`.
///
/// The parse is each userland's own -- three formats, three `Plan` types, three
/// `parse_document` functions -- but reading the file and saying what stopped it
/// is one question, and its answer names the path the caller typed rather than
/// the layer that could not read it. Both failures are environment failures, so
/// both are 125.
fn plan_from<P, E: std::error::Error + 'static>(
    path: &Path,
    parse: impl FnOnce(&str) -> Result<P, E>,
) -> Result<P, ExitCode> {
    let document = std::fs::read_to_string(path).map_err(|error| {
        fail(format_args!(
            "reading {}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })?;
    parse(&document).map_err(|error| {
        fail(format_args!(
            "{}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })
}

/// The provisioner a `--provision-*` flag configures.
///
/// Named by kind rather than held as a trait object, because a run reports an
/// archive layer's progress through an observer bound to that layer, which
/// only the layer's own type can bind.
enum Selected {
    Tarball(Tarball),
    Debian(Debian),
    Alpine(Alpine),
    Gentoo(Gentoo),
}

/// The provisioner a `--provision-*` flag configures, built, or `None` for a
/// run that provisions nothing.
///
/// Built before anything else a run does. A configuration the layer refuses, a
/// plan or pin document that does not read, and a key set this machine cannot
/// supply are each reported before a launch is composed, and before a
/// bootstrap spends minutes on a root that would then go unused.
fn provisioner(options: &Options) -> Result<Option<Selected>, ExitCode> {
    if let Some(tarball) = &options.provision_tar {
        return Ok(Some(Selected::Tarball(Tarball::new(tarball))));
    }
    if let Some(suite) = &options.provision_debian {
        return Ok(Some(Selected::Debian(debian_provisioner(suite, options)?)));
    }
    if let Some(release) = &options.provision_alpine {
        return Ok(Some(Selected::Alpine(alpine_provisioner(
            release, options,
        )?)));
    }
    if let Some(architecture) = &options.provision_gentoo {
        return Ok(Some(Selected::Gentoo(gentoo_provisioner(
            architecture,
            options,
        )?)));
    }
    Ok(None)
}

/// Publishes a root filesystem at `rootfs` through `provisioner`, reporting its
/// progress on standard error, or on the run's event stream.
///
/// An existing directory is reused as it stands. A reader of the progress that
/// goes away stops the run at the provisioner's next clean point, which leaves
/// no destination behind, and the run exits 141. So does a run that finished
/// before it reached such a point, since the reader left before the run did.
///
/// A `SIGINT` stops the run the same way, through an [`Interrupt`] held for
/// the run alone, and `fcage` then ends by the signal, as an interrupted
/// process does, with nothing of the run left behind. One that arrives after
/// the run's last clean point leaves the root it published, and `fcage` ends
/// by it all the same rather than launch. The launch that may follow an
/// uninterrupted run keeps `SIGINT` as it was. Where the hold cannot be taken, the run
/// goes ahead without it, and a `SIGINT` ends `fcage` as it did before.
fn provision(rootfs: &Path, provisioner: &mut Selected) -> Result<Provisioned, ExitCode> {
    let mut progress = Progress::new(std::io::stderr());
    progress.events = output::events();
    progress.interrupt = Interrupt::hold().ok();
    // A layer reports to the observer bound to it, which stops the run too. A
    // tarball reports nothing `fcage` prints, so its run's observer only stops
    // it.
    let publication = Provision::new(rootfs);
    let published = match provisioner {
        Selected::Tarball(tarball) => publication.observe(&mut progress).run(tarball),
        Selected::Debian(debian) => publication.run(&mut debian.observe(&mut progress)),
        Selected::Alpine(alpine) => publication.run(&mut alpine.observe(&mut progress)),
        Selected::Gentoo(gentoo) => publication.run(&mut gentoo.observe(&mut progress)),
    };
    let interrupted = progress
        .interrupt
        .take()
        .is_some_and(|interrupt| interrupt.requested());
    match published {
        Ok(_) | Err(ProvisionError::Cancelled) if progress.gone => {
            Err(ExitCode::from(output::broken_pipe()))
        }
        // An interrupt that arrived after the run's last clean point leaves the
        // root published, and is still an interrupt.
        Ok(_) | Err(ProvisionError::Cancelled) if interrupted => Err(end_by_interrupt()),
        Ok(provisioned) => Ok(provisioned),
        Err(error) => Err(fail(error)),
    }
}

/// Ends `fcage` by `SIGINT`, once an interrupted run has stopped.
///
/// A process that cleans up on `SIGINT` raises it again rather than exiting
/// with a code of its own, so that its parent learns it was interrupted: a
/// shell running a script stops the script when a command it waited for died
/// of `SIGINT`, and goes on when the command merely exited 130. The hold has
/// ended by the time this runs, so the signal does what it would have done
/// without one. The shell's code for it is what is returned, should the raise
/// return.
fn end_by_interrupt() -> ExitCode {
    let interrupt = rustix::process::Signal::INT;
    let _ = rustix::process::kill_process(rustix::process::getpid(), interrupt);
    ExitCode::from(ExitStatus::signaled(interrupt.as_raw()).shell_code())
}

/// What a provisioning run reports as it goes: each userland's progress, and
/// the output of the commands its bootstrap runs in a cage. Also whether the
/// run should stop, which it should once nothing reads what it reports, or
/// once it is interrupted.
///
/// Generic over where the report goes so that a test can hand it a pipe whose
/// reader has gone; a run hands it standard error. A run with an event stream
/// writes there instead, each line and each output a `provision` event.
struct Progress<W> {
    out: W,
    /// The run's event stream, which takes the place of `out` where the run
    /// has one.
    events: Option<Arc<output::EventStream>>,
    /// Whether a write found the reader gone. Nothing more is written once it
    /// has, and the run is asked to stop.
    gone: bool,
    /// The hold on `SIGINT` a run takes, whose `SIGINT` asks the run to stop.
    interrupt: Option<Interrupt>,
}

impl<W: std::io::Write> Progress<W> {
    fn new(out: W) -> Progress<W> {
        Progress {
            out,
            events: None,
            gone: false,
            interrupt: None,
        }
    }

    /// Writes one line of progress.
    fn line(&mut self, line: std::fmt::Arguments<'_>) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::progress(line.to_string())),
            None => output::say_to(&mut self.out, line),
        }
    }

    /// Writes what a command the run started wrote to `stream`, as it wrote
    /// it.
    fn output(
        &mut self,
        stream: ferroday_cage::provision::Stream,
        bytes: &[u8],
    ) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::command_output(stream, bytes)),
            None => output::pass_to(&mut self.out, bytes),
        }
    }

    /// Reports one step through `write`, unless the reader has already gone.
    fn report(&mut self, write: impl FnOnce(&mut Self) -> Result<(), output::ReaderGone>) {
        if self.gone {
            return;
        }
        self.gone = write(self).is_err();
    }

    /// Whether the run should stop: once nothing reads what it reports, or
    /// once it is interrupted.
    fn stops(&self) -> bool {
        self.gone || self.interrupt.as_ref().is_some_and(Interrupt::requested)
    }

    /// Reports a Debian bootstrap's step.
    fn debian(
        &mut self,
        event: &ferroday_cage::provision::debian::DebianEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::debian::DebianEvent;
        match event {
            DebianEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            DebianEvent::Index {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the indexes offer {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} stanzas this layer cannot act on"),
                },
            )),
            DebianEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            DebianEvent::Unsatisfiable {
                requirement,
                required_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {required_by} requires {requirement:?}, and {reason}"
            )),
            DebianEvent::Conflict {
                relation,
                stated_by,
                stated_in_base,
                against,
                against_in_base,
                ..
            } => self.line(format_args!(
                "fcage: {stated_by}{} states {relation:?}, and {}",
                if *stated_in_base {
                    ", which the base layer keeps,"
                } else {
                    ""
                },
                if *against_in_base {
                    format!("the base layer keeps {against}")
                } else {
                    format!("the resolution selects {against} too")
                },
            )),
            DebianEvent::Downloading {
                package,
                index,
                total,
                ..
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            DebianEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            // dpkg's own output passes straight through.
            DebianEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }

    /// Reports an Alpine bootstrap's step, in the same shape as a Debian one's,
    /// which is the point of
    /// [`AlpineEvent`](ferroday_cage::provision::alpine::AlpineEvent) carrying
    /// the same progress.
    fn alpine(
        &mut self,
        event: &ferroday_cage::provision::alpine::AlpineEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::alpine::AlpineEvent;
        match event {
            AlpineEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            // Said only where the release's own `apk` may resolve otherwise.
            AlpineEvent::Rules {
                apk_tools,
                measured_against,
                measured: false,
                ..
            } => self.line(format_args!(
                "fcage: {}, and the package set follows apk-tools {measured_against}'s rules",
                match apk_tools {
                    Some(version) => format!("the repositories offer apk-tools {version}"),
                    None => "no repository offers apk-tools".to_string(),
                },
            )),
            AlpineEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            AlpineEvent::Downloading {
                package,
                index,
                total,
                ..
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            AlpineEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            AlpineEvent::Script {
                package, script, ..
            } => self.line(format_args!("fcage: {package}: {script}")),
            // An install script's own output passes straight through.
            AlpineEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }
}

impl<W: std::io::Write> Progress<W> {
    /// Reports a Gentoo bootstrap's step, as the other layers do.
    fn gentoo(
        &mut self,
        event: &ferroday_cage::provision::gentoo::GentooEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::gentoo::GentooEvent;
        match event {
            GentooEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            GentooEvent::Resolved { stage3, .. } => self.line(format_args!(
                "fcage: resolved {} to build {} ({} bytes), vouched for by {}",
                stage3.variant(),
                stage3.build_id(),
                stage3.size(),
                stage3.certificate(),
            )),
            GentooEvent::Verifying { path, .. } => {
                self.line(format_args!("fcage: verifying {}", path.display()))
            }
            GentooEvent::Extracting { path, .. } => {
                self.line(format_args!("fcage: extracting {}", path.display()))
            }
            GentooEvent::Index {
                builds,
                skipped,
                generated,
                ..
            } => self.line(format_args!(
                "fcage: the binhost index names {builds} builds{}{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", {skipped} of which this layer cannot act on"),
                },
                generated.map_or_else(String::new, |at| format!(", generated at {at}")),
            )),
            GentooEvent::Database {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the root's package database describes {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} entries that name no package"),
                },
            )),
            GentooEvent::Planned {
                packages, bytes, ..
            } => self.line(format_args!(
                "fcage: installing {packages} packages ({bytes} bytes)"
            )),
            GentooEvent::Merging {
                package, version, ..
            } => self.line(format_args!("fcage: merging {package}-{version}")),
            GentooEvent::PhasesNotRun {
                package,
                version,
                phases,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} defines pkg_{} which this install does not run",
                phases.join(", pkg_"),
            )),
            GentooEvent::Replaced {
                package,
                version,
                paths,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} replaced {} the root already held: {}",
                match paths.len() {
                    1 => "a path".to_string(),
                    count => format!("{count} paths"),
                },
                paths.join(", "),
            )),
            GentooEvent::DependencyCycle { packages, .. } => self.line(format_args!(
                "fcage: a runtime dependency cycle among {} was broken to order the merge",
                packages.join(", "),
            )),
            // Reported before the run fails, so a caller fixing an install list
            // sees every atom the binhost cannot answer rather than the first.
            GentooEvent::Unsatisfiable {
                atom,
                wanted_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and no build {reason}"
            )),
            GentooEvent::Conflict {
                atom,
                stated_by,
                blocks,
                installed,
                ..
            } => self.line(format_args!(
                "fcage: {stated_by} blocks {blocks} with {atom}, which {}",
                if *installed {
                    "the root already has"
                } else {
                    "this same resolution would install"
                },
            )),
            GentooEvent::Occupied {
                package,
                slot,
                held,
                second,
                installed,
                atom,
                wanted_by,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and {second} would occupy slot {slot:?} of \
                 {package}, which {held} already takes {}",
                if *installed {
                    "in the root"
                } else {
                    "in this same resolution"
                },
            )),
            _ => Ok(()),
        }
    }
}

/// A tarball's run: its entries and reads go unreported, and the run stops as
/// a layer's does.
impl<W: std::io::Write> ferroday_cage::provision::ProvisionObserver for Progress<W> {
    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::debian::DebianObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::debian::DebianEvent<'_>) {
        self.report(|progress| progress.debian(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::alpine::AlpineObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::alpine::AlpineEvent<'_>) {
        self.report(|progress| progress.alpine(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::gentoo::GentooObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::gentoo::GentooEvent<'_>) {
        self.report(|progress| progress.gentoo(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

/// The Debian bootstrap the `--debian-*` flags configure, built.
fn debian_provisioner(
    suite: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::debian::Debian, ExitCode> {
    use ferroday_cage::provision::debian::{Debian, Plan};

    let mut builder = Debian::builder(suite).extract_only(options.debian_extract_only);
    if let Some(arch) = &options.debian_arch {
        builder = builder.architecture(arch.as_str());
    }
    if let Some(mirror) = &options.debian_mirror {
        builder = builder.mirror(mirror.as_str());
    }
    if !options.debian_components.is_empty() {
        builder = builder.components(options.debian_components.clone());
    }
    if !options.debian_include.is_empty() {
        builder = builder.include(options.debian_include.clone());
    }
    if !options.debian_exclude.is_empty() {
        builder = builder.exclude(options.debian_exclude.clone());
    }
    if let Some(path) = &options.debian_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(path) = &options.debian_pin {
        builder = builder.pin(plan_from(path, Plan::parse_document)?);
    }
    if let Some(cache) = &options.debian_cache {
        builder = builder.cache_dir(cache);
    }
    if let Some(keyring) = &options.debian_keyring {
        builder = builder.keyring(keyring);
    }
    for fallback in &options.debian_mirror_fallback {
        builder = builder.mirror_fallback(fallback.as_str());
    }
    for snapshot in &options.debian_snapshot_fallback {
        builder = builder.snapshot_fallback(snapshot.as_str());
    }
    if let Some(priority) = options.debian_base_priority {
        builder = builder.base_priority(priority);
    }
    if options.debian_trust_unsigned {
        builder = builder.trust_unsigned(true);
    }
    if options.debian_allow_stale_release {
        builder = builder.allow_stale_release(true);
    }
    if let Some(overlay) = &options.debian_pre_configure_overlay {
        builder = builder.pre_configure_overlay(overlay);
    }
    if let Some(epoch) = options.debian_source_date_epoch {
        builder = builder.source_date_epoch(epoch);
    }
    if let Some(map) = &options.debian_identity_map {
        builder = builder.identity_map(map.clone());
    }
    for repository in &options.debian_repositories {
        builder = builder.repository(repository.clone());
    }

    builder.build().map_err(fail)
}

/// The Alpine bootstrap the `--alpine-*` flags configure, built.
///
/// Mirrors [`debian_provisioner`] flag for flag where the two layers agree.
/// Where they do not, the difference is the archive's: apk publishes no
/// priority band, so there is no base-set floor and the install set is exactly
/// what `--alpine-include` names closed over its dependencies; and it has no
/// unsigned mode and no freshness window, so there is nothing for a
/// `--debian-*` counterpart of `trust-unsigned` or `allow-stale-release` to
/// relax.
fn alpine_provisioner(
    release: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::alpine::Alpine, ExitCode> {
    use ferroday_cage::provision::alpine::{Alpine, Plan, Repository};

    let usage = |message: String| usage_error(format_args!("{message}"));
    // The architecture the key sets are chosen by: the one named, or the host's,
    // which is what the builder would default to.
    let architecture = options
        .alpine_arch
        .clone()
        .unwrap_or_else(ferroday_cage::provision::alpine::host_architecture);

    let mut builder = Alpine::builder(release)
        .architecture(&architecture)
        .extract_only(options.alpine_extract_only);
    if let Some(mirror) = &options.alpine_mirror {
        builder = builder.mirror(mirror);
    }
    for fallback in &options.alpine_mirror_fallback {
        builder = builder.mirror_fallback(fallback);
    }
    if !options.alpine_components.is_empty() {
        builder = builder.components(options.alpine_components.clone());
    }
    if !options.alpine_include.is_empty() {
        builder = builder.include(options.alpine_include.clone());
    }
    if !options.alpine_exclude.is_empty() {
        builder = builder.exclude(options.alpine_exclude.clone());
    }
    if let Some(path) = &options.alpine_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(path) = &options.alpine_pin {
        builder = builder.pin(plan_from(path, Plan::parse_document)?);
    }
    if let Some(cache) = &options.alpine_cache {
        builder = builder.cache_dir(cache);
    }
    // Reading a key set is not spelling: the selector was checked when the
    // command line was parsed, so what is left is whether this machine can
    // supply the keys — an unreadable directory, a file that is not a PEM key,
    // a bundle holding none for the architecture. Those fail, as the library
    // reports the same failures when it resolves the keys itself, where a
    // repository spelled wrong is a usage error. A script telling "fix my
    // command line" from "fix my machine" reads the two codes.
    if let Some(keys) = &options.alpine_keys {
        builder = builder.keys(alpine_key_set("--alpine-keys", keys, &architecture).map_err(fail)?);
    }
    if let Some(overlay) = &options.alpine_pre_configure_overlay {
        builder = builder.pre_configure_overlay(overlay);
    }
    if let Some(map) = &options.alpine_identity_map {
        builder = builder.identity_map(map.clone());
    }
    if let Some(epoch) = options.alpine_source_date_epoch {
        builder = builder.source_date_epoch(epoch);
    }
    for spec in &options.alpine_repositories {
        let mut repository = Repository::builder(&spec.release)
            .keys(alpine_key_set("--alpine-repository", &spec.keys, &architecture).map_err(fail)?);
        if let Some(primary) = &spec.mirror {
            repository = repository.mirror(primary);
        }
        for fallback in &spec.fallbacks {
            repository = repository.mirror_fallback(fallback);
        }
        if !spec.components.is_empty() {
            repository = repository.components(spec.components.clone());
        }
        builder =
            builder.repository(repository.build().map_err(|error| {
                usage(format!("--alpine-repository: {}", ErrorChain::new(&error)))
            })?);
    }

    builder.build().map_err(fail)
}

/// The Gentoo bootstrap the `--gentoo-*` flags configure, built.
///
/// A run is two waves where the other two layers have one of a different shape:
/// the stage3 is extracted, and then the binary packages `--gentoo-install`
/// names are resolved against the root that produced and merged into it. A
/// command line that names no package does exactly the first: a stage3
/// bootstrap and nothing more.
fn gentoo_provisioner(
    architecture: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::gentoo::Gentoo, ExitCode> {
    use ferroday_cage::provision::gentoo::Plan;

    let mut builder = gentoo_archive(
        architecture,
        options.gentoo_mirror.as_deref(),
        &options.gentoo_mirror_fallback,
        options.gentoo_max_pointer_age,
    );
    if let Some(variant) = &options.gentoo_variant {
        builder = builder.variant(variant);
    }
    if let Some(binhost) = &options.gentoo_binhost {
        builder = builder.binhost(binhost);
    }
    if !options.gentoo_install.is_empty() {
        builder = builder.install(&options.gentoo_install);
    }
    if !options.gentoo_prefer_use.is_empty() {
        builder = builder.prefer_use(&options.gentoo_prefer_use);
    }
    if let Some(path) = &options.gentoo_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(build_id) = &options.gentoo_build_id {
        builder = builder.build_id(build_id);
    }
    if let Some(cache) = &options.gentoo_cache {
        builder = builder.cache_dir(cache);
    }

    builder.build().map_err(fail)
}

/// A Gentoo layer for `architecture`, reading the archive the flags name: the
/// primary `mirror` where one was given, the `fallbacks` behind it in order,
/// and the pointer age a listing or a bootstrap accepts.
///
/// A provisioning run and both listings start here, so a command line that
/// lists what an archive offers and one that installs from it read the same
/// archive, configured the same way.
fn gentoo_archive(
    architecture: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
    max_pointer_age: Option<Option<u64>>,
) -> ferroday_cage::provision::gentoo::GentooBuilder {
    let mut builder = ferroday_cage::provision::gentoo::Gentoo::builder(architecture);
    if let Some(mirror) = mirror {
        builder = builder.mirror(mirror);
    }
    for fallback in fallbacks {
        builder = builder.mirror_fallback(fallback);
    }
    if let Some(age) = max_pointer_age {
        builder = builder.max_pointer_age(age.map(days));
    }
    builder
}

/// A count of days as a duration.
fn days(count: u64) -> std::time::Duration {
    std::time::Duration::from_secs(count.saturating_mul(24 * 60 * 60))
}

/// Prints the stage3 variants an architecture publishes, from the signed
/// enumeration.
fn gentoo_variants(
    architecture: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
    max_pointer_age: Option<Option<u64>>,
) -> ExitCode {
    let builder = gentoo_archive(architecture, mirror, fallbacks, max_pointer_age);
    let mut gentoo = match builder.build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let variants = match gentoo.variants() {
        Ok(variants) => variants,
        Err(error) => return fail(error),
    };
    // The build id belongs beside the variant rather than in a heading: a
    // sub-architecture is built on its own cadence, so one document routinely
    // points different variants at different builds.
    output::print_stdout("the variant listing", |out| {
        for variant in variants.names() {
            let build = variants.build_id(variant).unwrap_or("");
            let size = variants.size(variant).unwrap_or(0);
            writeln!(out, "{variant}\t{build}\t{size}")?;
        }
        Ok(())
    })
}

/// Prints what the binhost publishes: every package name and its versions.
fn gentoo_packages(
    architecture: &str,
    binhost: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
) -> ExitCode {
    let builder = gentoo_archive(architecture, mirror, fallbacks, None).binhost(binhost);
    let mut gentoo = match builder.build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let catalogue = match gentoo.packages() {
        Ok(catalogue) => catalogue,
        Err(error) => return fail(error),
    };
    // One line per package, its versions after it: a name is what a caller
    // writes in an atom, and the versions are what tells them whether the one
    // they meant is on offer.
    output::print_stdout("the package listing", |out| {
        for name in catalogue.names() {
            let versions: Vec<&str> = catalogue.versions(name).collect();
            writeln!(out, "{name}\t{}", versions.join(" "))?;
        }
        Ok(())
    })
}

/// Prints what the Gentoo root at `root` already has installed.
///
/// An empty listing is reported on stderr rather than left as silence. The
/// library answers "no packages" for a root whose `/var/db/pkg` is absent,
/// which is a true answer about a directory that is not there and also exactly
/// what a mistyped path or a root of some other distribution produces. The
/// listing itself stays on stdout and the exit stays 0, because nothing failed;
/// what the note adds is that the reader learns the answer was empty rather
/// than inferring it from a blank screen. Entries the database holds that name
/// no package are left out of the listing, and their count is reported on
/// stderr the same way.
fn gentoo_installed(root: &Path) -> ExitCode {
    let installed = match ferroday_cage::provision::gentoo::installed(root) {
        Ok(installed) => installed,
        Err(error) => return fail(error),
    };
    // Said before the listing, so a reader that has gone stops it there.
    if installed.skipped() > 0
        && output::say(format_args!(
            "fcage: {} entries of the package database at {} name no package, and are not \
             listed",
            installed.skipped(),
            root.display(),
        ))
        .is_err()
    {
        return ExitCode::from(output::broken_pipe());
    }
    // Where entries were left out, the database is there and holds entries, so
    // the note says that none of them names a package rather than that it is
    // empty or absent.
    let said = match (installed.is_empty(), installed.skipped()) {
        (false, _) => Ok(()),
        (true, 0) => output::say(format_args!(
            "fcage: no packages are installed at {}: its package database is empty or \
             absent, and an absent one is what a root that is not a Gentoo root looks like",
            root.display(),
        )),
        (true, _) => output::say(format_args!(
            "fcage: no packages are installed at {}: no entry of its package database names one",
            root.display(),
        )),
    };
    if said.is_err() {
        return ExitCode::from(output::broken_pipe());
    }
    output::print_stdout("the installed listing", |out| {
        for package in installed.packages() {
            writeln!(
                out,
                "{}-{}\t{}\t{}",
                package.name(),
                package.version(),
                package.slot(),
                package.use_flags().collect::<Vec<_>>().join(" "),
            )?;
        }
        Ok(())
    })
}

/// Prints what each Gentoo release certificate the vendored keyring trusts can
/// still be trusted to do, and until when.
fn gentoo_keyring_horizon() -> ExitCode {
    use ferroday_cage::provision::gentoo::{Expiry, Gentoo};

    // The architecture is a coordinate the keyring knows nothing about, and a
    // listing reads no archive, so any well-formed one names the same keyring.
    let gentoo = match Gentoo::builder("amd64").build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let horizon = gentoo.keyring_horizon();
    output::print_stdout("the keyring horizon", |out| {
        for held in &horizon {
            writeln!(
                out,
                "{}\t{}\t{}\t{}",
                held.fingerprint,
                if held.signs { "signs" } else { "cannot-sign" },
                match held.expires {
                    Expiry::At(at) => at.to_string(),
                    Expiry::Never => "never".to_string(),
                    // No date established, and any reading added later that
                    // is not one.
                    _ => "unknown".to_string(),
                },
                held.user_id.as_deref().unwrap_or(""),
            )?;
        }
        // The spread, and deliberately not a single date to act on. Every
        // certificate in the keyring is an equally trusted anchor, so which one
        // signs a given document is the archive's choice rather than a property
        // this command can read: reducing the list to its earliest expiry
        // reports the keyring as nearly stale whenever the keyring holds a
        // short-dated certificate nothing currently signs with. The per-
        // certificate lines above are the answer, and this says how far apart
        // they run so a reader knows whether reading them matters.
        let signing = horizon.iter().filter(|held| held.signs).count();
        let mut dated = horizon.iter().filter_map(|held| held.expires.epoch());
        let bounds = dated.next().map(|first| {
            dated.fold((first, first), |(low, high), at| {
                (low.min(at), high.max(at))
            })
        });
        writeln!(
            out,
            "{} certificates, {signing} can sign\t{}",
            horizon.len(),
            match bounds {
                Some((low, high)) if low == high => format!("all expiring {low}"),
                Some((low, high)) => format!("expiring between {low} and {high}"),
                None => "none carrying an expiry".to_string(),
            },
        )
    })
}

#[cfg(test)]
mod tests;
