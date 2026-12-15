//! The supervisor: the process the caller's handle anchors on, which waits on
//! the command for it.
//!
//! It is the sandbox's init where there is a PID namespace and the launch stage
//! outside the sandbox where there is none ([`Role`]). [`supervise`] is its
//! loop: it collects exited children, serves the control socket's requests,
//! watches that socket for the caller's exit, and writes the command's status
//! record once the command has exited ([`report_status`]).

use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::process::{self, Pid, Signal, WaitOptions, WaitStatus};

use super::super::{process::STDERR_FILENO, sys};
use super::Context;
use super::signals::{drain_signals, ignore_outside_signals, ignore_sigpipe};
use crate::mechanism::protocol::{
    CONTROL_END, CONTROL_KILLED, CONTROL_SIGNAL, CONTROL_TERMINATE, STATUS_DUMPED, STATUS_EXITED,
    STATUS_SIGNALED, encode_status,
};

/// Who the supervisor is relative to the sandbox.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// PID 1 inside the sandbox's PID namespace. Its own exit tears the
    /// namespace down.
    Init,
    /// The launch stage outside the sandbox, when no PID namespace was
    /// requested: the command's parent, which collects its outcome.
    Outside,
}

/// Detaches the supervisor from the caller's streams before the long watch:
/// the report-pipe copy closes (the exec convention needs every copy gone),
/// the capture-pipe copies close (their end-of-file must track the command,
/// not this process), a caller-supplied standard stream closes (the supervisor
/// must not pin a caller resource for the sandbox's lifetime), stdio repoints
/// at `/dev/null` (a pipeline reading the caller's stdout must not wait for the
/// supervisor), and SIGPIPE becomes ignored so a status write after the handle
/// is dropped fails with `EPIPE` instead of killing the supervisor. Outside the
/// sandbox, every signal the supervisor does not need becomes ignored too; see
/// [`ignore_outside_signals`].
///
/// A terminal launch's replica is not among these. The only supervisor that
/// ever held one is the init, which allocated it and drops it itself before it
/// supervises; the launch stage never did. Dropping it costs the session
/// nothing: the controlling-terminal association `TIOCSCTTY` established is a
/// property of the session and survives every descriptor to the terminal
/// closing.
///
/// Everything here is best-effort: past this point there is no report pipe
/// to fail through, and none of these operations can fail in a way that
/// compromises supervision.
pub(super) fn supervisor_hygiene(context: &Context<'_>, role: Role) {
    // SAFETY: these raw descriptors are this process's own copies of the
    // launch channels, closed exactly once here and never used again in
    // this process.
    unsafe {
        rustix::io::close(context.report_fd.as_raw_fd());
        if let Some(stdout) = context.capture_stdout_fd {
            rustix::io::close(stdout.as_raw_fd());
        }
        if let Some(stderr) = context.capture_stderr_fd {
            rustix::io::close(stderr.as_raw_fd());
        }
        // The caller-supplied standard streams, each if it landed anywhere but
        // on the standard-stream numbers the repoint below covers. One
        // descriptor may serve more than one stream — a caller is free to hand
        // the same open file to standard output and standard error — so a
        // number already closed here is skipped rather than closed twice, which
        // would risk closing whatever the kernel had since handed that number
        // to.
        let caller = [context.stdin_fd, context.stdout_fd, context.stderr_fd]
            .map(|fd| fd.map_or(-1 as RawFd, |fd| fd.as_raw_fd()));
        for (index, &fd) in caller.iter().enumerate() {
            let earlier = caller.get(..index).unwrap_or_default();
            if fd > STDERR_FILENO && !earlier.contains(&fd) {
                rustix::io::close(fd);
            }
        }
    }
    let _ = rustix::stdio::dup2_stdin(context.null_fd);
    let _ = rustix::stdio::dup2_stdout(context.null_fd);
    let _ = rustix::stdio::dup2_stderr(context.null_fd);
    // SAFETY: the null descriptor's job ends with the stdio repoint above;
    // closed exactly once and never used again in this process.
    unsafe { rustix::io::close(context.null_fd.as_raw_fd()) };
    let _ = ignore_sigpipe();
    if role == Role::Outside {
        let _ = ignore_outside_signals();
    }
}

/// A channel of the supervisor's poll.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Watch {
    /// The descriptor the children's `SIGCHLD` arrives on.
    Children,
    /// The supervised process's pidfd, until it first reports an exit.
    Exit,
    /// The control socket, until it hangs up.
    Control,
}

/// The supervisor loop: reap, forward, watch, report.
///
/// Sleeps in one poll over the children's signal descriptor, the supervised
/// process's pidfd, and the control socket. Control traffic is a termination
/// request (SIGTERM to the command), a signal to deliver to the command, word
/// that the caller has killed the command, a request to end the sandbox, or a
/// hangup — the caller exited or dropped the last handle — which ends the
/// sandbox the same way when `stop_with_caller` is set and is otherwise
/// ignored; see [`end_sandbox`]. When the supervised
/// process exits, its wait status goes out over the status pipe and the
/// supervisor exits; as namespace init, that exit makes the kernel kill every
/// remaining namespace member.
///
/// Every child's exit, stop, or continuation wakes the poll through
/// `SIGCHLD`, so a zombie is collected as soon as it exits, an orphan that
/// reparented to the init included.
///
/// # A held exit
///
/// The pidfd turns readable once the supervised process has exited, and stays
/// readable from then on, so it is polled only until it first reports. Its
/// exit is not always collectable by then: a process tracing it with `ptrace`
/// holds its exit until it lets go, and until then a wait of its parent's does
/// not see it at all. As the init, the supervisor then ends every other process
/// of the namespace, as its own exit would a moment later: the tracer goes with
/// them, which lets go of the exit, and the `SIGCHLD` that follows wakes the
/// collection.
///
/// Outside, the tracer is not the supervisor's to end. It is a process of the
/// sandbox that the launch joined, or any process of the user's, a debugger the
/// user attached among them. So the supervisor sleeps until the tracer lets go,
/// and reports the exit then. Once the command has been killed, by the caller
/// or at the sandbox's end, nothing waits for more than that it is gone: the
/// supervisor exits without a record, and the caller reports the kill.
///
/// # Stops
///
/// As the init, the supervisor continues a child that a terminal's `^Z`
/// stopped. The sandbox's process group is in the caller's session when the
/// sandbox keeps it; see [`take_process_group`]. Where the group's members
/// have no parent in another group of that session, the kernel discards a stop
/// sent by the terminal; where they do, as when the caller's reaper is a
/// subreaper in the same session, `^Z` would stop the command with nothing in
/// the sandbox to resume it. A stop by `SIGTTIN` or `SIGTTOU`, which the
/// terminal sends a background read or write, is left alone: the call that
/// raised it would raise it again as soon as the process continued. Outside,
/// the command shares the caller's process group, a stop of it is the
/// caller's job control, and the supervisor does not ask about stops.
///
/// [`take_process_group`]: crate::mechanism::postfork::child::session::take_process_group
pub(super) fn supervise(
    context: &Context<'_>,
    exit: Option<BorrowedFd<'_>>,
    children: BorrowedFd<'_>,
    child: Option<Pid>,
    role: Role,
) -> ! {
    let stops = match role {
        Role::Init => WaitOptions::UNTRACED,
        Role::Outside => WaitOptions::empty(),
    };
    let mut watch_exit = exit.is_some();
    let mut watch_control = true;
    let mut released = false;
    // Outside: whether the command has been killed, so that an exit a tracer
    // holds is not waited for.
    let mut killed = false;
    // A sandbox with no command of its own, asked to terminate: every process
    // of it has been sent `SIGTERM`, and it ends once none is left.
    let mut terminating = false;
    loop {
        // Only the live channels are polled, gathered to the front: a retired
        // pidfd would be ready on every pass.
        let mut watched = [Watch::Children; 3];
        let mut fds = [
            PollFd::new(&children, PollFlags::IN),
            PollFd::new(&children, PollFlags::IN),
            PollFd::new(&children, PollFlags::IN),
        ];
        let mut live: usize = 1;
        if let (true, Some(exit)) = (watch_exit, &exit)
            && let (Some(slot), Some(fd)) = (watched.get_mut(live), fds.get_mut(live))
        {
            *slot = Watch::Exit;
            *fd = PollFd::new(exit, PollFlags::IN);
            live = live.saturating_add(1);
        }
        if watch_control && let (Some(slot), Some(fd)) = (watched.get_mut(live), fds.get_mut(live))
        {
            *slot = Watch::Control;
            *fd = PollFd::new(&context.control_fd, PollFlags::IN);
            live = live.saturating_add(1);
        }
        // Terminating with no command of its own, the sandbox's other processes
        // are no children of this one, so nothing wakes it as they end: it
        // looks again at an interval instead.
        let timeout = terminating.then(|| crate::poll::timeout(ALONE_INTERVAL));
        let Some(polled) = fds.get_mut(..live) else {
            sys::exit_group(127)
        };
        match rustix::event::poll(polled, timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            // An unpollable descriptor set has no recovery; exit visibly.
            // As init the exit also tears the namespace down.
            Err(_) => sys::exit_group(127),
        }
        let ready = |watch: Watch| {
            watched
                .iter()
                .take(live)
                .zip(&fds)
                .any(|(&slot, fd)| slot == watch && !fd.revents().is_empty())
        };

        if ready(Watch::Exit) {
            watch_exit = false;
        }

        if ready(Watch::Control) {
            // Each request is one packet; a shorter one fills the front.
            let mut request = [0u8; 2];
            match rustix::io::read(context.control_fd, &mut request) {
                // Hangup: every caller-side handle is gone. A hangup stays
                // readable, so the socket is not polled again.
                Ok(0) => {
                    if context.plan.stop_with_caller {
                        end_sandbox(role, child);
                        killed = true;
                    }
                    watch_control = false;
                }
                Ok(read) => match (request[0], read) {
                    // Termination is a request to the command, not the
                    // namespace: SIGTERM is deliverable and trappable there,
                    // docker-stop style. ESRCH means it already exited; the
                    // wait below handles the rest.
                    (CONTROL_TERMINATE, _) => match child {
                        Some(child) => {
                            let _ = process::kill_process(child, Signal::TERM);
                        }
                        // With no command of its own, termination is a request
                        // to every process of the sandbox, which its init alone
                        // can send.
                        None if role == Role::Init => {
                            terminating = true;
                            let _ = sys::kill_all(Signal::TERM);
                        }
                        None => {}
                    },
                    // A signal is the command's too, forwarded as termination
                    // is, since an init receives from outside its namespace
                    // only the signals it has a handler for. It ends nothing
                    // of the sandbox's own: with no command, every process is
                    // sent it, and the sandbox holds once they are gone.
                    (CONTROL_SIGNAL, 2) => {
                        if let Some(signal) = Signal::from_named_raw(i32::from(request[1])) {
                            let _ = match child {
                                Some(child) => process::kill_process(child, signal),
                                None if role == Role::Init => sys::kill_all(signal),
                                None => Ok(()),
                            };
                        }
                    }
                    (CONTROL_KILLED, _) => killed = true,
                    (CONTROL_END, _) => {
                        end_sandbox(role, child);
                        killed = true;
                    }
                    _ => {}
                },
                Err(Errno::INTR) => {}
                Err(_) => watch_control = false,
            }
        }

        // The signals first, then the waits they announced: a child that
        // changes state after the drain sends one more, which wakes the next
        // poll.
        drain_signals(children);

        // Collect zombies on every wake. The supervised process's exit ends
        // supervision: its wait status goes out over the status pipe.
        //
        // `wait` rather than `waitpid(None, ...)`: rustix renders the latter as
        // pid 0, which is "any child in *this process's* process group" and not
        // the "any child" this loop needs. The supervised process leaves that
        // group whenever the sandbox has a session of its own, and a command
        // free to call `setsid` itself can leave it at any time; either way a
        // group-scoped wait answers `ECHILD` for a child that is sitting there
        // exited, and the loop below reads that as "something else reaped it"
        // and exits without a status.
        loop {
            match process::wait(WaitOptions::NOHANG | stops) {
                Ok(Some((pid, status))) if status.stopped() => {
                    // A stopped child is this process's unreaped child, so
                    // its pid names nothing else.
                    if status.stopping_signal() == Some(Signal::TSTP.as_raw()) {
                        let _ = process::kill_process(pid, Signal::CONT);
                    }
                }
                Ok(Some((pid, status))) if Some(pid) == child => {
                    collect_exited();
                    report_status(context.status_fd, status);
                    sys::exit_group(0)
                }
                Ok(Some(_)) | Err(Errno::INTR) => {}
                Ok(None) => break,
                // With no command of its own, no child at all is the init's
                // ordinary state between further commands.
                Err(Errno::CHILD) if child.is_none() => break,
                // No children left yet no status for the supervised
                // process: something else reaped it. Unreportable;
                // exiting without a record surfaces as a lost
                // supervisor.
                Err(_) => sys::exit_group(127),
            }
        }

        // Terminating with no command of its own, and nothing left: the
        // sandbox has ended as its command's exit would end it.
        if terminating && !sys::others_remain() {
            collect_exited();
            report_outcome(context.status_fd, STATUS_EXITED, 0);
            sys::exit_group(0)
        }

        // The supervised process has exited, and no wait could collect it: a
        // tracer holds its exit. See "A held exit" above.
        if child.is_some() && !watch_exit {
            match role {
                Role::Init if !released => {
                    let _ = sys::kill_all(Signal::KILL);
                    released = true;
                }
                Role::Outside if killed => sys::exit_group(0),
                _ => {}
            }
        }
    }
}

/// Ends the sandbox from its supervisor, without waiting for the command.
///
/// As the init, the supervisor exits, and its exit has the kernel kill every
/// process of the namespace; no status is reported, since whoever asked has
/// let go of the sandbox. From outside, it kills the command and keeps
/// supervising, so the command's exit is still collected and reported.
fn end_sandbox(role: Role, child: Option<Pid>) {
    match (role, child) {
        (Role::Init, _) => sys::exit_group(1),
        // The command is this process's unreaped child until the wait in the
        // supervisor loop collects it, so its pid names nothing else.
        (Role::Outside, Some(child)) => {
            let _ = process::kill_process(child, Signal::KILL);
        }
        // Outside the sandbox there is always a command; nothing to end.
        (Role::Outside, None) => {}
    }
}

/// Collects every child process that has already exited, without waiting for
/// one that has not.
///
/// Called once the command's own exit is collected, so the usage the status
/// record reports includes what the rest of the sandbox finished before then.
/// As the init, those are the orphans that reparented to it since its last
/// wake; outside the sandbox the command was the only child, and nothing is
/// left.
fn collect_exited() {
    loop {
        match process::wait(WaitOptions::NOHANG) {
            Ok(Some(_)) | Err(Errno::INTR) => {}
            Ok(None) | Err(_) => return,
        }
    }
}

/// The bit of a wait status that says the kernel dumped the terminated
/// process's core, which `WCOREDUMP` tests. rustix reads the signal from a
/// wait status and not this bit.
const WCOREFLAG: i32 = 0x80;

/// Writes the status record: the command's outcome, and what the command and
/// the descendants this process collected used, as
/// [`STATUS_RECORD_LEN`](crate::mechanism::STATUS_RECORD_LEN) lays it out.
///
/// A failed write means the caller dropped the handle; with SIGPIPE ignored it
/// is an `EPIPE` to swallow, since there is no one left to report to.
fn report_status(fd: BorrowedFd<'_>, status: WaitStatus) {
    let (kind, value) = if let Some(code) = status.exit_status() {
        (STATUS_EXITED, code)
    } else if let Some(signal) = status.terminating_signal() {
        let dumped = status.as_raw() & WCOREFLAG != 0;
        (
            if dumped {
                STATUS_DUMPED
            } else {
                STATUS_SIGNALED
            },
            signal,
        )
    } else {
        // Neither exited nor signaled cannot describe a reaped process;
        // exit without a record rather than invent one.
        sys::exit_group(127)
    };
    report_outcome(fd, kind, value);
}

/// Writes the status record for an outcome of `kind` and `value`, with what
/// this process's collected descendants used; see [`report_status`].
fn report_outcome(fd: BorrowedFd<'_>, kind: u32, value: i32) {
    // A failure reports the outcome without usage rather than losing it.
    let usage = sys::children_usage().ok();
    let record = encode_status(kind, value, usage.as_ref());
    let _ = rustix::io::write(fd, &record);
}

/// How often a sandbox with no command of its own, terminating, looks whether
/// any process of it is left.
const ALONE_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
