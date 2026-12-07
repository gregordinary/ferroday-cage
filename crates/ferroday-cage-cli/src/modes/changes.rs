//! `--changes` and `--apply-changes`: what a run wrote through an overlay,
//! listed one change a line or as one document, or written into another
//! tree.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::Overlay;
use ferroday_cage::provision::{ChangeSet, Protected, ProvisionError};

use super::tree_value;
use crate::args::{
    Invocation, help_or_version, into_string, mode_conflict, mode_value, parse_epoch,
    relative_value,
};
use crate::exit::fail;
use crate::{listing, output};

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
            let one = !value.as_bytes().contains(&b'/')
                && relative_value("--protect-name", value.clone()).is_ok();
            if !one {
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
