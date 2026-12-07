//! The modes other than a launch, each the parser of its own arguments and
//! the execution it selects: removing a tree a launch left, exporting a root
//! file system, listing and applying an overlay's changes, running a command
//! in a session, the Gentoo listings, and the host report.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::provision::{ChangeSet, Protected, ProvisionError};
use ferroday_cage::{ErrorChain, IdentityMap, Overlay, Stdio};

use crate::args::{
    Arity, Invocation, fetchable_mirror, flag_value, help_or_version, into_string, mode_conflict,
    mode_value, parse_epoch, parse_identity_map, parse_pointer_age, parse_seconds, parse_stdin,
    relative_value, value_for,
};
use crate::exit::{USAGE, fail};
use crate::{check_env_name, client, events, gentoo_archive, listing, output, session};

/// What a removal deletes, besides the tree it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Removal {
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
pub(crate) fn parse_removal(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_gentoo_variants(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_gentoo_keyring(args: Vec<OsString>) -> Result<Invocation, String> {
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

/// Parses a `--gentoo-packages` command line, excluding the program name.
///
/// A listing reads the binhost index and prints it, so it takes the
/// architecture, the sub-architecture tree, and where to read them from. As
/// with the other listing modes, every other flag configures a launch that does
/// not happen here.
///
/// The tree has no default, so a listing without `--gentoo-binhost` is refused
/// here, as the usage error it is, rather than by the layer once it runs.
pub(crate) fn parse_gentoo_packages(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_gentoo_installed(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_export(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_changes(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_exec(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn parse_apply_changes(args: Vec<OsString>) -> Result<Invocation, String> {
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
pub(crate) fn remove_tree(dest: &Path, map: IdentityMap, removal: Removal) -> ExitCode {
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
pub(crate) fn list_changes(overlay: &Overlay, json: bool) -> ExitCode {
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
pub(crate) fn apply_changes(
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
pub(crate) fn export_rootfs(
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

/// Prints the stage3 variants an architecture publishes, from the signed
/// enumeration.
pub(crate) fn gentoo_variants(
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
pub(crate) fn gentoo_packages(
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
pub(crate) fn gentoo_installed(root: &Path) -> ExitCode {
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
pub(crate) fn gentoo_keyring_horizon() -> ExitCode {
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
