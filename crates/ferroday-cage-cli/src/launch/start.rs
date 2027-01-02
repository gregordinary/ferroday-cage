//! Starting a launch and waiting it out: the builder either kind of launch
//! is started through, its standard streams judged and relayed, a launch on
//! a terminal of its own or plainly, and the wait under the run's deadline.

use std::process::ExitCode;
use std::time::Duration;

use ferroday_cage::relay::Escalation;
use ferroday_cage::{
    Cage, CageBuilder, DestinationQuery, Error, ExitStatus, Explanation, NetStack, PathQuery, Pty,
    ResolvedCgroup, ResolvedInputs, Restriction, RestrictionBuilder, Running, Stdio, SyscallQuery,
    Terminal,
};

use crate::events::{Event, Fault};
use crate::exit::{Diagnostic, Ended, Failure, conclude, fail, finish};
use crate::{apparmor, output, seccomp, streams, terminal};

/// A launch builder as `fcage` drives one: [`CageBuilder`] or
/// [`RestrictionBuilder`], built, asked what the build records, and started
/// plainly or on a terminal, with its three standard-stream settings.
pub(super) trait Launcher: Sized {
    /// What the builder builds: a [`Cage`] or a [`Restriction`].
    type Built;

    /// The builder's three standard-stream settings.
    const STREAMS: StreamSettings<Self>;

    /// Builds the launch.
    fn build(self) -> Result<Self::Built, Error>;

    /// What the build resolved its inputs to.
    fn resolved_inputs(built: &Self::Built) -> ResolvedInputs;

    /// The cgroup the launch is placed in, or the limits it runs without.
    fn resolved_cgroup(built: &Self::Built) -> Option<ResolvedCgroup>;

    /// What the launch would answer a system call of its command.
    fn explain_syscall(built: &Self::Built, call: &SyscallQuery) -> Explanation;

    /// What the launch would decide about a path its command could open.
    fn explain_path(built: &Self::Built, path: &PathQuery) -> Explanation;

    /// What the launch would decide about a network destination, with `stack`
    /// attached where it has one.
    fn explain_destination(
        built: &Self::Built,
        stack: Option<&NetStack>,
        to: &DestinationQuery,
    ) -> Explanation;

    /// Why `fcage` starts no such launch though it builds, where the AppArmor
    /// profile `fcage` ships is in force and would leave the command too much.
    fn refused_under_the_profile(built: &Self::Built) -> Option<String>;

    /// Starts the built launch's command on the streams its builder holds.
    fn spawn(built: &Self::Built) -> Result<Running<'static>, Error>;

    /// Starts the built launch's command on a pseudoterminal of its own,
    /// returning the caller's end of it.
    fn spawn_terminal(
        built: &Self::Built,
        terminal: &Terminal,
    ) -> Result<(Running<'static>, Pty), Error>;
}

impl Launcher for CageBuilder {
    type Built = Cage;

    const STREAMS: StreamSettings<CageBuilder> = StreamSettings {
        get: [
            CageBuilder::get_stdin,
            CageBuilder::get_stdout,
            CageBuilder::get_stderr,
        ],
        set: [CageBuilder::stdin, CageBuilder::stdout, CageBuilder::stderr],
    };

    fn build(self) -> Result<Cage, Error> {
        CageBuilder::build(self)
    }

    fn resolved_inputs(built: &Cage) -> ResolvedInputs {
        built.resolved_inputs()
    }

    fn resolved_cgroup(built: &Cage) -> Option<ResolvedCgroup> {
        built.resolved_cgroup()
    }

    fn explain_syscall(built: &Cage, call: &SyscallQuery) -> Explanation {
        built.explain_syscall(call)
    }

    fn explain_path(built: &Cage, path: &PathQuery) -> Explanation {
        built.explain_path(path)
    }

    fn explain_destination(
        built: &Cage,
        stack: Option<&NetStack>,
        to: &DestinationQuery,
    ) -> Explanation {
        built.explain_destination(stack, to)
    }

    /// The profile holds a sandbox's command to its child profile.
    fn refused_under_the_profile(_: &Cage) -> Option<String> {
        None
    }

    fn spawn(built: &Cage) -> Result<Running<'static>, Error> {
        built.spawn()
    }

    fn spawn_terminal(built: &Cage, terminal: &Terminal) -> Result<(Running<'static>, Pty), Error> {
        built.spawn_terminal(terminal)
    }
}

impl Launcher for RestrictionBuilder {
    type Built = Restriction;

    const STREAMS: StreamSettings<RestrictionBuilder> = StreamSettings {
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

    fn build(self) -> Result<Restriction, Error> {
        RestrictionBuilder::build(self)
    }

    fn resolved_inputs(built: &Restriction) -> ResolvedInputs {
        built.resolved_inputs()
    }

    fn resolved_cgroup(built: &Restriction) -> Option<ResolvedCgroup> {
        built.resolved_cgroup()
    }

    fn explain_syscall(built: &Restriction, call: &SyscallQuery) -> Explanation {
        built.explain_syscall(call)
    }

    fn explain_path(built: &Restriction, path: &PathQuery) -> Explanation {
        built.explain_path(path)
    }

    /// A restriction's command runs on the caller's own network, which no
    /// stack attaches to.
    fn explain_destination(
        built: &Restriction,
        _: Option<&NetStack>,
        to: &DestinationQuery,
    ) -> Explanation {
        built.explain_destination(to)
    }

    /// A restricted command with no Landlock domain could reach the user's
    /// other `fcage` processes, which [`apparmor::restriction_refusal`]
    /// explains.
    fn refused_under_the_profile(built: &Restriction) -> Option<String> {
        apparmor::in_force()
            .then(|| apparmor::restriction_refusal(&built.resolved_inputs().hardening))?
    }

    fn spawn(built: &Restriction) -> Result<Running<'static>, Error> {
        built.spawn()
    }

    fn spawn_terminal(
        built: &Restriction,
        terminal: &Terminal,
    ) -> Result<(Running<'static>, Pty), Error> {
        built.spawn_terminal(terminal)
    }
}

/// Builds a launch, refusing one `fcage` does not start under the AppArmor
/// profile it ships.
pub(super) fn build<B: Launcher>(builder: B) -> Result<B::Built, Failure> {
    let built = builder.build()?;
    match B::refused_under_the_profile(&built) {
        None => Ok(built),
        Some(refusal) => Err(Failure::Fcage(Diagnostic(Fault::plain("fcage", refusal)))),
    }
}

/// [Builds](build) a launch, says on standard error what the build leaves
/// unapplied, and starts it with `spawn`.
///
/// Every launch `fcage` makes passes through here, whichever builder it is and
/// however it starts: plain, on a terminal, or held at the pending seam. What a
/// build records as unapplied is therefore said on every path, rather than on
/// the paths that remember to say it. A reader of the notice that has gone
/// stops the launch before anything is started.
pub(super) fn start<B: Launcher, T>(
    builder: B,
    spawn: impl FnOnce(&B::Built) -> Result<T, Error>,
) -> Result<T, Failure> {
    let built = build(builder)?;
    say_unapplied_cgroup(B::resolved_cgroup(&built))
        .map_err(|output::ReaderGone| Failure::ReaderGone)?;
    Ok(spawn(&built)?)
}

/// A launch builder's three standard-stream settings, in stream order: the
/// getter that reads each and the setter that replaces it.
///
/// [`CageBuilder`] and [`RestrictionBuilder`] spell the three alike, so one
/// wiring serves both.
pub(super) struct StreamSettings<B> {
    /// Each stream's disposition as the builder holds it.
    get: [fn(&B) -> &Stdio; 3],
    /// Each stream's setter.
    set: [fn(B, Stdio) -> B; 3],
}

/// Judges `fcage`'s standard streams for a launch, starting nothing.
///
/// A stream the builder leaves inherited is handed over as `fcage` holds it,
/// unless `terminal` says a pseudoterminal replaces all three. The builder is
/// asked rather than the flags, so a profile's stream settings count exactly as
/// `--stdin` does. A refused stream is reported here and ends the run with
/// [`FAILED`] before anything is provisioned or launched.
///
/// [`FAILED`]: crate::exit::FAILED
pub(super) fn judge_streams<B: Launcher>(
    builder: &B,
    terminal: bool,
) -> Result<streams::Judged, ExitCode> {
    let inherited = if terminal {
        [false; 3]
    } else {
        B::STREAMS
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
pub(super) fn route_streams<B: Launcher>(
    builder: B,
    judged: streams::Judged,
) -> Result<(B, streams::StreamRelay), ExitCode> {
    let mut relay = judged.start().map_err(fail)?;
    let mut builder = builder;
    for (replacement, set) in relay.take_replacements().into_iter().zip(B::STREAMS.set) {
        if let Some(fd) = replacement {
            builder = set(builder, Stdio::from_fd(fd));
        }
    }
    Ok((builder, relay))
}

/// Runs a launch on a pseudoterminal of its own and relays the caller's
/// terminal to it.
///
/// The signals the relay reads are blocked first, before anything else the run
/// may start, so no thread of this process is left able to take one; raw mode is
/// entered last, inside the relay, so every failure up to that point leaves the
/// caller's terminal untouched.
pub(super) fn run_on_a_terminal<B: Launcher>(
    builder: B,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> ExitCode {
    let signals = match terminal::HeldSignals::install() {
        Ok(signals) => signals,
        Err(error) => return conclude(Err(error.into())),
    };
    let launched = start(builder, |built| {
        B::spawn_terminal(built, &terminal::terminal_for_caller())
    });
    let (running, pty) = match launched {
        Ok(launched) => launched,
        Err(failure) => return conclude(Err(failure)),
    };
    conclude(supervise(running, |running| {
        terminal::relay(running, pty, signals, timeout, kill_after)
    }))
}

/// Runs a launch on the standard streams `judged` says it takes: starts the
/// relays the judgement calls for, starts the launch with each relayed stream
/// routed through its relay, and waits it out under the run's deadline.
pub(super) fn run_plainly<B: Launcher>(
    builder: B,
    judged: streams::Judged,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> ExitCode {
    let (builder, relay) = match route_streams(builder, judged) {
        Ok(routed) => routed,
        Err(code) => return code,
    };
    let outcome = start(builder, B::spawn).and_then(|running| {
        supervise(running, |running| {
            wait_with_deadline(running, timeout, kill_after)
        })
    });
    finish(relay, outcome)
}

/// Says on standard error that the cgroup limits are not applied, where the
/// launch runs without them: they are not required, and no parent is named to
/// apply them beneath.
///
/// The record a build resolves to reports the limits as unapplied; this is
/// where a reader of `fcage`'s output learns it. [`start`] says it for every
/// launch.
fn say_unapplied_cgroup(cgroup: Option<ResolvedCgroup>) -> Result<(), output::ReaderGone> {
    match cgroup {
        Some(ResolvedCgroup::NotApplied { .. }) => output::say(format_args!(
            "fcage: the cgroup limits are not applied: they are not required, and no \
             --cgroup-parent names a parent to apply them beneath"
        )),
        _ => Ok(()),
    }
}

/// Waits a released command out through `wait`: says that it started, and
/// writes the seccomp filter's refusals while `wait` runs.
pub(super) fn supervise<'obs, T>(
    running: Running<'obs>,
    wait: impl FnOnce(Running<'obs>) -> T,
) -> T {
    output::report_event(&Event::started(running.pid()));
    seccomp::writing_refusals(running, wait)
}

/// Waits a launch out under the optional deadline, escalating as
/// [`Escalation`] says. An [`Ended`] with no status means the deadline fired.
///
/// The blocking half of the two waits `fcage` has; the terminal relay drives
/// the same escalation from its poll loop.
pub(super) fn wait_with_deadline(
    mut running: Running<'_>,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> Result<Ended, Failure> {
    let mut escalation = Escalation::new(timeout, kill_after);
    let waited = wait_out(&mut running, &mut escalation);
    let usage = running.usage();
    match waited {
        Ok(status) => Ok(Ended {
            status: escalation.outcome(status),
            usage,
        }),
        Err(error) => Err(Failure::from(error).using(usage)),
    }
}

/// Waits for the command's status, acting on each of `escalation`'s deadlines
/// as it passes.
fn wait_out(running: &mut Running<'_>, escalation: &mut Escalation) -> Result<ExitStatus, Error> {
    loop {
        // No deadline left: either none was asked for, or the escalation has
        // run its course and only the outcome is outstanding.
        let Some(deadline) = escalation.deadline() else {
            return running.wait();
        };
        match running.wait_deadline(deadline)? {
            Some(status) => return Ok(status),
            None => escalation.expire(running)?,
        }
    }
}
