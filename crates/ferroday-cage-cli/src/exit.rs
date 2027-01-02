//! How `fcage` ends: the exit codes of its own, the diagnostic a failure is
//! reported through, and the conclusion of a run.
//!
//! A run's outcome becomes the process's exit status: the command's own
//! status, 124 where `--timeout` expired first, as `timeout(1)` answers, the
//! code a library error names, or 125 for a failure of `fcage`'s own. A command
//! line `fcage` cannot understand exits 2. A run that relays its streams
//! concludes once the relays have settled, so that what `fcage` says about the
//! run lands after the command's last bytes in a relayed file, and a relay that
//! failed makes the status 125 whatever the command's was. Each failure is said
//! once: a line on standard error, or a `failed` event on the run's event
//! stream.

use std::process::ExitCode;

use ferroday_cage::relay::RelayError;
use ferroday_cage::{Error, ExitStatus, ResourceUsage};

use crate::events::{Event, Fault};
use crate::{output, streams};

/// The exit code of a command line `fcage` cannot understand.
pub(crate) const USAGE: u8 = 2;

/// `timeout(1)`'s exit code for an expired `--timeout`, whatever became of the
/// command afterwards.
pub(crate) const TIMED_OUT: u8 = 124;

/// The exit code of a failure of `fcage`'s own: a sandbox it could not build or
/// launch, a root filesystem it could not provision, a stream it refused or
/// could not relay.
///
/// [`Error::shell_code`] answers 125 for every launch failure but the exec
/// step's. This is the same code for the failures that are not an [`Error`], so
/// a script reads one code for "`fcage` failed" whatever part of it failed.
pub(crate) const FAILED: u8 = 125;

/// Reports a failure of `fcage`'s own, and returns [`FAILED`].
pub(crate) fn fail(diagnostic: impl Into<Diagnostic>) -> ExitCode {
    fail_with(diagnostic, FAILED)
}

/// Reports a failure after which `fcage` exits `code`, and returns `code`: a
/// line on standard error, or a `failed` event on the run's event stream.
fn fail_with(diagnostic: impl Into<Diagnostic>, code: u8) -> ExitCode {
    output::report_event(&Event::failed(diagnostic.into().0, code));
    ExitCode::from(code)
}

/// What [`fail`] reports: a message of `fcage`'s own, or an error rendered with
/// every cause beneath it, and what the event stream names of it.
///
/// The library's errors, and the OS errors `fcage` meets on its own, keep their
/// causes out of their messages and return them from `source()`. Printing one
/// with `{}` would therefore drop the OS error underneath it, so each converts
/// through [`Fault::of`], which renders it through [`ErrorChain`] and names the
/// errno beneath it. The conversions name each error type rather than covering
/// every type at once, so an error type without one is refused as an argument
/// to [`fail`] at compile time, rather than accepted as a message that has lost
/// its cause.
///
/// [`ErrorChain`]: ferroday_cage::ErrorChain
pub(crate) struct Diagnostic(pub(crate) Fault);

impl From<Fault> for Diagnostic {
    /// A failure already told apart: what it names is what the event names.
    fn from(fault: Fault) -> Diagnostic {
        Diagnostic(fault)
    }
}

impl From<String> for Diagnostic {
    fn from(message: String) -> Diagnostic {
        Diagnostic(Fault::plain("fcage", message))
    }
}

impl From<std::fmt::Arguments<'_>> for Diagnostic {
    fn from(message: std::fmt::Arguments<'_>) -> Diagnostic {
        Diagnostic(Fault::plain("fcage", message.to_string()))
    }
}

impl From<Error> for Diagnostic {
    /// The library's failure, by the variant, the step and the errno the
    /// event stream names it with.
    fn from(error: Error) -> Diagnostic {
        Diagnostic(Fault::of_cage(&error))
    }
}

/// Declares the conversion of each error type `fcage` reports into a
/// [`Diagnostic`], with the name the event stream gives its failures.
macro_rules! diagnostic_from_errors {
    ($($error:ty => $kind:literal),+ $(,)?) => {
        $(
            impl From<$error> for Diagnostic {
                fn from(error: $error) -> Diagnostic {
                    Diagnostic(Fault::of($kind, &error))
                }
            }
        )+
    };
}

diagnostic_from_errors!(
    ferroday_cage::NetStackError => "netstack",
    ferroday_cage::provision::ProvisionError => "provision",
    ferroday_cage::provision::alpine::AlpineError => "provision",
    ferroday_cage::provision::debian::DebianError => "provision",
    ferroday_cage::provision::gentoo::GentooError => "provision",
    RelayError => "relay",
    streams::StartError => "relay",
);

/// Reports a usage error found once a launch's inputs are read, such as a
/// profile that contradicts a flag, and returns [`USAGE`].
///
/// On an event stream it is one `failed` event, without the pointer to the
/// help a person reads on standard error.
pub(crate) fn usage_error(message: std::fmt::Arguments<'_>) -> ExitCode {
    if output::has_events() {
        return fail_with(
            Diagnostic(Fault::plain("usage", message.to_string())),
            USAGE,
        );
    }
    output::report(format_args!("fcage: {message}"));
    output::report(format_args!("Try 'fcage --help' for usage."));
    ExitCode::from(USAGE)
}

/// Settles a run that relayed its streams: the relays first, then the outcome.
pub(crate) fn finish(relay: streams::StreamRelay, outcome: Result<Ended, Failure>) -> ExitCode {
    let undelivered = settle(relay);
    settled_code(outcome, &undelivered)
}

/// Stops the stream relays, and returns each one that failed, with its
/// failure.
///
/// Called before `fcage` says anything about how the run ended, so that its
/// own words land after the command's last bytes in a relayed file.
pub(crate) fn settle(relay: streams::StreamRelay) -> Vec<(&'static str, std::io::Error)> {
    relay.finish()
}

/// Maps a settled run onto the process exit status, and says how it ended:
/// the outcome first, and then each relay in `undelivered`, whose failure
/// makes the status [`FAILED`] whatever the command's was.
///
/// A relay that failed lost output the command believed delivered, or could
/// not return the input the command did not read, which is a failure of
/// `fcage` rather than of the command. It is said after the outcome, so the
/// last thing the run says is what decides its status.
pub(crate) fn settled_code(
    outcome: Result<Ended, Failure>,
    undelivered: &[(&'static str, std::io::Error)],
) -> ExitCode {
    let code = conclude(outcome);
    undelivered_code(undelivered).unwrap_or(code)
}

/// Says that each relay in `undelivered` failed, and answers [`FAILED`] where
/// any did, the status a run whose relay failed exits with whatever its
/// command's was.
///
/// Said after the outcome, so the last thing a run says is what decides its
/// status. A launch and `fcage --exec` both settle their relays this way.
pub(crate) fn undelivered_code(undelivered: &[(&'static str, std::io::Error)]) -> Option<ExitCode> {
    if undelivered.is_empty() {
        return None;
    }
    for (streams, error) in undelivered {
        let fault = Fault::doing(
            "relay",
            format_args!("relaying the command's {streams}"),
            error,
        );
        output::report_event(&Event::failed(fault, FAILED));
    }
    Some(ExitCode::from(FAILED))
}

/// Why a run ended with no status of the command's to report.
pub(crate) enum Failure {
    /// The library failed, and its error says which exit code that is.
    Cage(Error),
    /// A wait on the command failed, so its outcome is lost: the library's
    /// error, as [`Cage`](Self::Cage), and what the command used by then. Boxed,
    /// since the figures are larger than every other failure together.
    Lost(Error, Option<Box<ResourceUsage>>),
    /// A part of `fcage`'s own failed, such as the network stack or the
    /// terminal relay's plumbing, which exits [`FAILED`].
    Fcage(Diagnostic),
    /// A reader of `fcage`'s own output went away before the run was done,
    /// which ends it as a writer to a closed pipe ends.
    ReaderGone,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        Failure::Cage(error)
    }
}

impl From<RelayError> for Failure {
    /// The sandbox failing under the terminal relay is the library's failure,
    /// so a launch that fails the same way with and without a terminal exits
    /// the same way. The relay's own plumbing failing is `fcage`'s.
    ///
    /// A relay whose write to the caller found no reader left has lost its
    /// reader, which ends the run as any write of `fcage`'s to a closed pipe
    /// does.
    fn from(error: RelayError) -> Failure {
        match error {
            RelayError::Cage(error) => Failure::Cage(error),
            RelayError::Io { source, .. } if source.kind() == std::io::ErrorKind::BrokenPipe => {
                Failure::ReaderGone
            }
            other => Failure::Fcage(other.into()),
        }
    }
}

impl Failure {
    /// The failure of a wait on a command that had used `usage`.
    pub(crate) fn using(self, usage: Option<ResourceUsage>) -> Failure {
        match self {
            Failure::Cage(error) => Failure::Lost(error, usage.map(Box::new)),
            other => other,
        }
    }

    /// Reports the failure and returns its exit code.
    pub(crate) fn report(self) -> ExitCode {
        match self {
            Failure::Cage(error) => {
                let code = error.shell_code();
                fail_with(error, code)
            }
            Failure::Lost(error, usage) => {
                let code = error.shell_code();
                fail_with(Fault::of_cage(&error).using(usage.as_deref()), code)
            }
            Failure::Fcage(diagnostic) => fail(diagnostic),
            // Standard error says nothing, since the reader that went may be
            // its own. An event stream may still be read, and its reader is
            // owed the run's last event.
            Failure::ReaderGone => {
                let code = output::broken_pipe();
                if output::has_events() {
                    let gone = "a reader of what the run writes went away before the run was done";
                    return fail_with(Diagnostic(Fault::plain("reader-gone", gone.into())), code);
                }
                ExitCode::from(code)
            }
        }
    }
}

/// How a launch's command ended, as `fcage` concludes it.
pub(crate) struct Ended {
    /// The command's status, or `None` where `--timeout` expired first,
    /// whatever became of the command afterwards.
    pub(crate) status: Option<ExitStatus>,
    /// What the command and its descendants used, where anything was read.
    pub(crate) usage: Option<ResourceUsage>,
}

/// Maps a run's outcome onto the process exit status, and says how the
/// command ended on the run's event stream.
pub(crate) fn conclude(outcome: Result<Ended, Failure>) -> ExitCode {
    match outcome {
        Ok(ended) => {
            // The timeout(1) convention: 124 announces an expired timeout,
            // whatever became of the command afterwards.
            let code = ended.status.map_or(TIMED_OUT, |status| status.shell_code());
            output::report_event(&Event::exited(ended.status, ended.usage.as_ref(), code));
            ExitCode::from(code)
        }
        Err(failure) => failure.report(),
    }
}
