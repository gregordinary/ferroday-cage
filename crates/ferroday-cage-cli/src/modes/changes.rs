//! `--changes` and `--apply-changes`: what a run wrote through an overlay,
//! listed one change a line or as one document, or written into another
//! tree.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use ferroday_cage::Overlay;
use ferroday_cage::provision::{ChangeSet, Protected, ProvisionError};

use crate::args::{Invocation, Options};
use crate::exit::fail;
use crate::{listing, output};

/// What `--changes` and `--apply-changes` take of their own: the upper a run
/// wrote through, and for an application the tree the changes go into and
/// which of them it writes.
///
/// The lowers the changes are read against are `--overlay-lower`, a launch's
/// flag meaning the same in all three, and `--json` is the one every listing
/// shares; both are read from the options a launch reads them from.
#[derive(Default)]
pub(crate) struct ChangesArgs {
    pub(crate) upper: Option<PathBuf>,
    pub(crate) to: Option<PathBuf>,
    /// The paths and names `--protect` and `--protect-name` keep, in the order
    /// given.
    pub(crate) protected: Vec<Protected>,
    pub(crate) no_protection: bool,
    pub(crate) only: Vec<PathBuf>,
    pub(crate) since: Option<SystemTime>,
    pub(crate) links_leading_out: bool,
}

/// What `--changes` asks for: the overlay a run wrote through, and how its
/// changes are printed.
pub(crate) struct ChangesRequest {
    /// The overlay whose upper and lowers are read.
    pub(crate) overlay: Overlay,
    /// Whether the listing is printed as JSON rather than as text.
    pub(crate) json: bool,
}

/// A `--changes` invocation, from the options its command line gave.
pub(crate) fn changes_invocation(options: Options) -> Result<Invocation, String> {
    // The walk established that the flag is present, so this is a guard
    // rather than a live path.
    let upper = options
        .changes
        .upper
        .ok_or_else(|| "--changes requires a value".to_string())?;
    if options.overlay_lowers.is_empty() {
        return Err(
            "--changes requires --overlay-lower, the lowers the run's changes are read against"
                .to_string(),
        );
    }
    Ok(Invocation::Changes(ChangesRequest {
        overlay: written_through(upper, options.overlay_lowers),
        json: options.json,
    }))
}

/// What `--apply-changes` asks for: the overlay a run wrote through, the
/// tree its changes go into, which of them are written, and how the outcome
/// is printed.
pub(crate) struct ApplyChangesRequest {
    pub(crate) overlay: Overlay,
    /// The tree written into.
    pub(crate) to: PathBuf,
    /// The protected paths: the library's defaults and the caller's, or
    /// the caller's alone.
    pub(crate) protected: Vec<Protected>,
    /// The paths whose changes are applied, with what lies beneath them;
    /// every change where empty.
    pub(crate) only: Vec<PathBuf>,
    /// The reference time, where one was given.
    pub(crate) since: Option<std::time::SystemTime>,
    /// Whether a symbolic link leading out of the tree is written rather
    /// than refused.
    pub(crate) links_leading_out: bool,
    /// Whether what the apply wrote or refused is printed as JSON rather
    /// than as text.
    pub(crate) json: bool,
}

/// An `--apply-changes` invocation, from the options its command line gave.
pub(crate) fn apply_changes_invocation(options: Options) -> Result<Invocation, String> {
    let ChangesArgs {
        upper,
        to,
        mut protected,
        no_protection,
        only,
        since,
        links_leading_out,
    } = options.changes;
    let upper = upper.ok_or_else(|| "--apply-changes requires a value".to_string())?;
    if options.overlay_lowers.is_empty() {
        return Err(
            "--apply-changes requires --overlay-lower, the lowers the run's changes \
                    are read against"
                .to_string(),
        );
    }
    let to = to.ok_or_else(|| {
        "--apply-changes requires --to, the directory the changes are written into".to_string()
    })?;
    if !no_protection {
        protected.splice(0..0, Protected::defaults());
    }
    Ok(Invocation::ApplyChanges(ApplyChangesRequest {
        overlay: written_through(upper, options.overlay_lowers),
        to,
        protected,
        only,
        since,
        links_leading_out,
        json: options.json,
    }))
}

/// The overlay a run wrote through: `upper` over `lowers`, in the order the
/// command line gave them.
fn written_through(upper: PathBuf, lowers: Vec<PathBuf>) -> Overlay {
    lowers
        .into_iter()
        .fold(Overlay::new().upper(upper), Overlay::lower)
}

impl ChangesRequest {
    /// Prints what a run wrote through `overlay`: one change a line, or with
    /// `json` one document, [`listing::ChangeListing`].
    pub(crate) fn run(self) -> ExitCode {
        let ChangesRequest { overlay, json } = self;
        let changes = match ChangeSet::read(&overlay) {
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
}

impl ApplyChangesRequest {
    /// Writes what a run wrote through `overlay` into `to`.
    ///
    /// As text, each path written is printed on standard output, each path
    /// passed over is said on standard error, and on a refusal each refused
    /// path is said there with why. With `json`, all of it is one document on
    /// standard output, [`listing::ApplyListing`], printed for a refusal too,
    /// and standard error carries only the failure.
    pub(crate) fn run(self) -> ExitCode {
        let ApplyChangesRequest {
            overlay,
            to,
            protected,
            only,
            since,
            links_leading_out,
            json,
        } = self;
        let changes = match ChangeSet::read(&overlay) {
            Ok(changes) => changes,
            Err(error) => return fail(error),
        };
        let mut apply = changes.apply(&to).protected(protected);
        if !only.is_empty() {
            apply =
                apply.filter(move |change| only.iter().any(|path| change.path().starts_with(path)));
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
}
