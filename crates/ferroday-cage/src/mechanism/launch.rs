//! The caller's side of a launch.
//!
//! [`spawn`] launches a sandbox and returns once its command is executing.
//! [`spawn_pending`] returns with the command held at the gate before its
//! `execve`, as a [`PendingLaunch`], for a caller that attaches something to
//! the sandbox first. Both fork the launch stage with the launch's channels
//! ([`fork_launch`]), have a range map established through its delegate, and
//! read the report pipe until it settles. A launch that fails after the fork is
//! torn down before the error is returned.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType};
use rustix::process;
use rustix::process::Signal;

use super::channel::{self, Waited};
use super::diagnose::{Labels, launch_channel_error, setup_error, spawn_error};
use super::foreground::Foreground;
use super::gate::{Unreleased, release};
#[cfg(feature = "hardening")]
use super::listener;
#[cfg(feature = "hardening")]
use super::plan::SeccompReports;
use super::plan::{IdentityPlan, JoinTarget, LaunchPlan, StdioPlan};
use super::postfork::child;
use super::postfork::process::{Forked, above_stdio, await_exit, is_running, reap_after};
use super::protocol::{
    CONTROL_END, CreatedTarget, PIPES_LEN, PROCEED_BYTE, Report, TERMINAL_BYTE,
    decode_pipes_failure, read_report,
};
use super::sys::PidfdFork;
use super::{frame, sys};
use crate::Network;
use crate::error::{Error, SetupStep};
use crate::observer::Progress;
use crate::terminal::Terminal;

/// Refuses a launch that would hand the command a directory as a standard
/// stream.
///
/// A directory descriptor is a path as well as a stream: `/proc/self/fd/N` and
/// `openat(N, "..")` walk from it through the host's filesystem, past any root
/// the sandbox swapped in, and nothing in the default posture stands in the
/// way. No program reads its input from a directory or writes its output to
/// one, so the refusal takes nothing a command could use.
///
/// Checked at the launch rather than at build, because
/// [`Inherit`](StdioPlan::Inherit) hands over whatever the caller's own
/// descriptor names at the moment of the fork. A stream the launch replaces is
/// not examined: a terminal launch replaces all three, and capture replaces the
/// output pair.
fn refuse_directory_streams(plan: &LaunchPlan, observe: bool, terminal: bool) -> Result<(), Error> {
    if terminal {
        return Ok(());
    }
    refuse_directory("standard input", &plan.stdin, rustix::stdio::stdin())?;
    if !observe {
        refuse_directory("standard output", &plan.stdout, rustix::stdio::stdout())?;
        refuse_directory("standard error", &plan.stderr, rustix::stdio::stderr())?;
    }
    Ok(())
}

/// One stream's half of [`refuse_directory_streams`]. `own` is the caller's
/// descriptor at the stream's number, which [`Inherit`](StdioPlan::Inherit)
/// hands over.
///
/// A closed descriptor hands the command nothing, so it passes.
fn refuse_directory(
    stream: &'static str,
    disposition: &StdioPlan,
    own: BorrowedFd<'_>,
) -> Result<(), Error> {
    let handed = match disposition {
        StdioPlan::Null => return Ok(()),
        StdioPlan::Inherit => own,
        StdioPlan::Fd(fd) => fd.as_fd(),
    };
    match rustix::fs::fstat(handed) {
        Ok(stat)
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::Directory =>
        {
            Err(Error::StreamIsDirectory { stream })
        }
        Ok(_) | Err(Errno::BADF) => Ok(()),
        Err(errno) => Err(spawn_error(errno)),
    }
}

/// A launched sandbox, as handed to the running-sandbox handle: the command
/// is executing and these are the caller's ends of its channels.
pub(crate) struct Launched {
    /// Pidfd of the supervisor: the sandbox init inside the PID namespace,
    /// or the command process itself without one. The kill handle.
    pub(crate) pidfd: OwnedFd,
    /// The supervisor's host pid, informational.
    pub(crate) pid: u32,
    /// Caller end of the control socket.
    pub(crate) control: OwnedFd,
    /// Read end of the status pipe.
    pub(crate) status: OwnedFd,
    /// Read end of the command's captured standard output, when observing.
    pub(crate) stdout: Option<OwnedFd>,
    /// Read end of the command's captured standard error, when observing.
    pub(crate) stderr: Option<OwnedFd>,
    /// The launch stage, for the handle to reap after the status arrives.
    /// `None` with a PID namespace, where the launch stage is reaped at spawn
    /// time and the init is not the caller's child process. Reaped through its
    /// pidfd so the deferred reap targets exactly this process and cannot alias
    /// a pid a concurrent reaper freed and the OS recycled.
    pub(crate) reap: Option<Forked>,
    /// The caller's terminal, where the launch lent the sandbox its
    /// foreground, for the handle to hand back.
    pub(crate) foreground: Option<Foreground>,
    /// The receiving end of the seccomp filter's reports, where they are made.
    #[cfg(feature = "hardening")]
    pub(crate) seccomp_reports: Option<SeccompReports>,
}

/// The caller's ends of a freshly forked launch: the launch stage and every
/// channel the caller keeps, returned by [`fork_launch`] in the parent.
struct ParentSide {
    /// The launch stage (stage A), forked directly from the caller.
    stage: Forked,
    /// Caller end of the control socket.
    host_sock: OwnedFd,
    /// Read end of the report pipe.
    report_read: OwnedFd,
    /// Read end of the status pipe.
    status_read: OwnedFd,
    /// Read end of the captured standard output, when observing.
    stdout: Option<OwnedFd>,
    /// Read end of the captured standard error, when observing.
    stderr: Option<OwnedFd>,
    /// Caller end of the proceed gate, present only for a gated launch: a
    /// byte releases the gated command, a close abandons it.
    proceed: Option<OwnedFd>,
    /// Caller end of the map gate, present only for a range-mapped launch:
    /// stage A signals ready on it after unsharing, the caller applies the
    /// map against stage A's pid, and the go byte releases the stage.
    map_gate: Option<OwnedFd>,
    /// Caller end of the terminal channel, present only for a terminal launch:
    /// the sandbox sends the primary of the pseudoterminal it allocated over
    /// it, and [`receive_primary`] takes it.
    terminal: Option<OwnedFd>,
    /// The receiving end of the seccomp filter's reports, where they are made.
    #[cfg(feature = "hardening")]
    seccomp_reports: Option<SeccompReports>,
    /// The caller's terminal, where the launch lends the sandbox its
    /// foreground. Dropped with the rest of this on a launch that fails, which
    /// hands the foreground back.
    foreground: Option<Foreground>,
}

/// What the running kernel answers `mount_setattr` with, read from its release
/// once: the kernel under a process does not change.
static RUNNING_KERNEL_SETATTR: LazyLock<child::Setattr> =
    LazyLock::new(child::Setattr::of_running_kernel);

/// Marshals the launch data, creates the launch channels, and forks the
/// launch stage.
///
/// In the child this never returns: it runs [`child::stage_a`] over the
/// [`child::Inherited`] assembled before the fork, and nothing else of this
/// module. The stage ends in `execve` or `exit_group`. In the
/// parent it returns the caller's ends of the channels. A `gated` launch
/// additionally carries a proceed gate, whose other end the command stage
/// blocks on before `execve`; a `terminal` launch additionally carries the
/// terminal channel, over which the sandbox sends the primary of the
/// pseudoterminal it allocates for itself.
///
/// The caller's terminal is lent to the sandbox here, as [`Foreground`]
/// decides, and the decision travels to the init in the context.
///
/// Where a seccomp filter's refusals are reported, the thread that serves its
/// listener is started first, and handed the caller's end of the listener
/// channel once the stage is forked; see [`prepare_listener`].
///
/// `join` names the process that holds a running sandbox's namespaces, where
/// the launch is a further command joining that sandbox: the launch stage
/// joins them rather than creating its own, and no map gate is made, since the
/// namespace it joins is mapped already.
fn fork_launch(
    plan: &LaunchPlan,
    observe: bool,
    gated: bool,
    terminal: Option<&Terminal>,
    cgroup_procs: Option<BorrowedFd<'_>>,
    join: Option<JoinTarget<'_>>,
) -> Result<ParentSide, Error> {
    #[cfg(feature = "hardening")]
    let (listening, seccomp_reports) = prepare_listener(plan)?;
    // Every launch that builds or joins a sandbox writes an identity map in a
    // stage forked from here; see `idmap::caller_undumpable`.
    if plan.nested.is_some() && crate::idmap::caller_undumpable() {
        return Err(Error::NotDumpable);
    }
    refuse_directory_streams(plan, observe, terminal.is_some())?;
    let foreground = Foreground::lend(plan, observe, terminal.is_some())?;

    // Pre-fork marshaling, caller side. The pointer arrays and identity-map
    // lines are the last pieces the sandbox stages need; they are assembled
    // here, where allocation is still permitted, and only read after the
    // fork.
    let mut argv: Vec<*const u8> = Vec::with_capacity(plan.args.len() + 2);
    argv.push(plan.program.as_ptr().cast());
    argv.extend(plan.args.iter().map(|arg| arg.as_ptr().cast::<u8>()));
    argv.push(std::ptr::null());
    let mut envp: Vec<*const u8> = Vec::with_capacity(plan.env.len() + 1);
    envp.extend(plan.env.iter().map(|entry| entry.as_ptr().cast::<u8>()));
    envp.push(std::ptr::null());

    // The single-identity map lines, formatted here where the euid and egid
    // are still the caller's. A range-mapped launch writes no lines; its map
    // goes through the delegate against the gated stage.
    let (uid_line, gid_line) = match &plan.identity {
        IdentityPlan::Single => crate::idmap::single_identity_lines(),
        IdentityPlan::Ranged { .. } => (Vec::new(), Vec::new()),
    };

    // Both ends of every channel are kept off the standard streams' numbers,
    // the caller's as well as the sandbox's; see `above_stdio`.
    let pair = |(mut first, mut second): (OwnedFd, OwnedFd)| {
        above_stdio(&mut first)?;
        above_stdio(&mut second)?;
        Ok((first, second))
    };
    // Seqpacket keeps each message whole: the pidfd delivery and each control
    // request on the control socket, ready and go on the map gate, go on the
    // proceed gate, and the primary on the terminal channel. Everything the
    // caller writes to a process of the launch goes over one of them, since a
    // send on a socket can be told not to raise `SIGPIPE`, whose default action
    // would end a caller writing to a sandbox that had just died.
    let seqpacket = || {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .and_then(pair)
    };

    let (host_sock, cage_sock) = seqpacket().map_err(spawn_error)?;
    // The map gate, created only when a delegate writes the map: one
    // seqpacket pair carries ready out and go back, the shape the control
    // socket already set. A joining launch establishes no map of its own.
    let map_gate = if plan.identity.is_ranged() && join.is_none() {
        Some(seqpacket().map_err(spawn_error)?)
    } else {
        None
    };
    // One descriptor serves the null stdin disposition, the placeholders the
    // launch stage holds closed standard numbers with, and the supervisor's
    // own stdio; opened read-write so it fits all three.
    let mut null = rustix::fs::open(
        c"/dev/null",
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(spawn_error)?;
    above_stdio(&mut null).map_err(spawn_error)?;
    // The proceed gate exists only for a gated launch.
    let proceed = if gated {
        Some(seqpacket().map_err(spawn_error)?)
    } else {
        None
    };
    // The terminal channel exists only for a terminal launch. The
    // pseudoterminal itself is allocated inside the sandbox, from the
    // `/dev/ptmx` the sandbox sees, so its replica is a node the command can
    // name; only the primary crosses back.
    let terminal_channel = if terminal.is_some() {
        Some(seqpacket().map_err(spawn_error)?)
    } else {
        None
    };
    // The listener channel exists only where a seccomp filter's refusals are
    // reported. The command stage makes the listener as it installs the
    // filter, and the listener crosses back before the command runs.
    #[cfg(feature = "hardening")]
    let listener_channel = if plan.hardening.reported.is_some() {
        Some(seqpacket().map_err(spawn_error)?)
    } else {
        None
    };
    #[cfg(not(feature = "hardening"))]
    let listener_channel: Option<(OwnedFd, OwnedFd)> = None;

    // One slot per mount op, where the setup keeps what an op mounted while it
    // still needs it, allocated here because the child cannot allocate.
    let mounts: Vec<child::MountSlot> = plan.ops.iter().map(|_| Default::default()).collect();

    // The stages' context, assembled before the fork, so that nothing of this
    // module runs in the child but the call into the stages.
    let context = child::Inherited {
        plan,
        argv: &argv,
        envp: &envp,
        uid_line: &uid_line,
        gid_line: &gid_line,
        control_fd: cage_sock.as_fd(),
        null_fd: null.as_fd(),
        observe,
        proceed_fd: proceed.as_ref().map(|(_, stage)| stage.as_fd()),
        map_gate_fd: map_gate.as_ref().map(|(_, stage)| stage.as_fd()),
        stdin_fd: plan.stdin.caller_fd(),
        stdout_fd: plan.stdout.caller_fd(),
        stderr_fd: plan.stderr.caller_fd(),
        terminal,
        terminal_channel_fd: terminal_channel
            .as_ref()
            .map(|(_, sandbox)| sandbox.as_fd()),
        listener_channel_fd: listener_channel
            .as_ref()
            .map(|(_, sandbox)| sandbox.as_fd()),
        take_foreground: foreground.is_some(),
        mounts: &mounts,
        cgroup_procs_fd: cgroup_procs,
        // A remount reaches no mount beneath the one it names, which would leave
        // one the command can write to run programs from.
        setattr: if plan.noexec_writable {
            child::Setattr::Offered
        } else {
            *RUNNING_KERNEL_SETATTR
        },
        join,
    };

    // SAFETY: the child-process branch runs `child::stage_a` over the context
    // assembled above, which performs raw rustix syscalls over the data frozen
    // before the fork — no allocation, no locking, no libc — and never
    // returns: every path ends in `execve` or `exit_group`.
    match unsafe { sys::fork_with_pidfd() } {
        Err(errno) => Err(spawn_error(errno)),
        Ok(PidfdFork::Child) => sys::in_child(|| child::stage_a(&context)),
        Ok(PidfdFork::ParentOf(mut stage_a)) => {
            // The pidfd the fork opened, kept off a standard number where a
            // number above them is free; see `above_stdio`.
            let _ = above_stdio(&mut stage_a.pidfd);
            // Close the caller's copies of the sandbox-side ends.
            drop(cage_sock);
            drop(null);
            let CallerPipes {
                report_read,
                status_read,
                stdout,
                stderr,
            } = receive_pipes(&host_sock, &stage_a, observe, Labels::of(plan))?;
            let proceed = proceed.map(|(caller, stage)| {
                drop(stage);
                caller
            });
            let map_gate = map_gate.map(|(caller, stage)| {
                drop(stage);
                caller
            });
            let terminal = terminal_channel.map(|(caller, sandbox)| {
                drop(sandbox);
                caller
            });
            // The command stage sends the filter's listener over the channel
            // before it executes the command, and the thread receives it.
            #[cfg(feature = "hardening")]
            if let (Some(listening), Some((caller, sandbox))) = (listening, listener_channel) {
                drop(sandbox);
                listening.hand(caller);
            }
            Ok(ParentSide {
                stage: stage_a,
                host_sock,
                report_read,
                status_read,
                stdout,
                stderr,
                proceed,
                map_gate,
                terminal,
                #[cfg(feature = "hardening")]
                seccomp_reports,
                foreground,
            })
        }
    }
}

/// The caller's ends of the pipes the launch stage makes; see
/// [`receive_pipes`].
struct CallerPipes {
    report_read: OwnedFd,
    status_read: OwnedFd,
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
}

/// Receives the read ends of the launch's pipes from the launch stage `stage`,
/// on the first message of the control socket.
///
/// The stage makes the pipes, so that no write end is ever in this process for
/// a fork on another of its threads to copy: such a copy would keep the end of
/// the pipe from arriving for as long as the forked process lived. The control
/// socket's far end can be copied so, which is why the wait watches the stage
/// beside it.
///
/// The stage has forked nothing yet, so on any failure it is ended here and
/// nothing of the launch is left. One it reports itself is that failure. Fewer
/// descriptors than it sent is this process at its descriptor limit.
fn receive_pipes(
    control: &OwnedFd,
    stage: &Forked,
    observe: bool,
    labels: Labels<'_>,
) -> Result<CallerPipes, Error> {
    let received = channel::receive(control.as_fd(), stage, |control| {
        let mut record = [0u8; PIPES_LEN];
        frame::recv_with_fds(control, &mut record).map(|(bytes, fds)| (bytes, record, fds))
    });
    let failure = match received {
        Ok(Some((PIPES_LEN, record, mut fds))) => match decode_pipes_failure(record) {
            None => {
                for fd in fds.iter_mut().flatten() {
                    // Kept off a standard number where a number above them is
                    // free; see `above_stdio`.
                    let _ = above_stdio(fd);
                }
                match fds {
                    [Some(report_read), Some(status_read), stdout, stderr]
                        if stdout.is_some() == observe && stderr.is_some() == observe =>
                    {
                        return Ok(CallerPipes {
                            report_read,
                            status_read,
                            stdout,
                            stderr,
                        });
                    }
                    _ => spawn_error(Errno::MFILE),
                }
            }
            Some((Some(step), errno)) => setup_error(step, errno.raw_os_error(), 0, labels),
            Some((None, errno)) => spawn_error(errno),
        },
        Ok(_) => Error::SupervisorLost,
        Err(errno) => launch_channel_error(errno),
    };
    stage.kill();
    let _ = stage.reap();
    Err(failure)
}

/// Receives the primary of the sandbox's pseudoterminal over the terminal
/// channel, for a terminal launch whose command is past the point the primary
/// is sent: `None` for any other launch.
///
/// The primary is already waiting on the channel, so one that does not arrive
/// leaves the command running on a terminal nobody holds. That is a defect in
/// this library rather than a state to hand out, so the launch is torn down
/// through `supervisor` with it.
fn receive_primary(parent: &ParentSide, supervisor: &OwnedFd) -> Result<Option<OwnedFd>, Error> {
    let Some(channel) = &parent.terminal else {
        return Ok(None);
    };
    match receive_tagged(channel, TERMINAL_BYTE) {
        Ok(Some(primary)) => Ok(Some(primary)),
        outcome => {
            abort_launch(&parent.stage, supervisor);
            Err(match outcome {
                Err(err) => err,
                _ => launch_channel_error(Errno::PROTO),
            })
        }
    }
}

/// Receives the descriptor a channel of the launch's own carries on one
/// message of the payload byte `tag`.
///
/// `None` when the channel hung up without one: every process that could have
/// sent it is gone, having failed first, and the report pipe says which step.
/// Anything but that one message is a broken protocol.
pub(super) fn receive_tagged(channel: &OwnedFd, tag: u8) -> Result<Option<OwnedFd>, Error> {
    let mut payload = [0u8; 1];
    let (bytes, received) =
        frame::recv_with_fd(channel.as_fd(), &mut payload).map_err(launch_channel_error)?;
    match (bytes, received) {
        (0, _) => Ok(None),
        (1, Some(mut received)) if payload[0] == tag => {
            // Kept off a standard number where a number above them is free;
            // see `above_stdio`.
            let _ = above_stdio(&mut received);
            Ok(Some(received))
        }
        _ => Err(launch_channel_error(Errno::PROTO)),
    }
}

/// Starts the thread that serves a reporting filter's listener, where `plan`'s
/// refusals are reported, before the launch forks; see
/// [`listener::prepare`].
#[cfg(feature = "hardening")]
fn prepare_listener(
    plan: &LaunchPlan,
) -> Result<(Option<listener::Awaiting>, Option<SeccompReports>), Error> {
    match &plan.hardening.reported {
        Some(reported) => {
            let (awaiting, reports) =
                listener::prepare(reported).map_err(|source| Error::Spawn { source })?;
            Ok((Some(awaiting), Some(reports)))
        }
        None => Ok((None, None)),
    }
}

/// Starts a launch, gated or not: forks the launch stage and, for a range tier,
/// establishes the identity map through its delegate.
///
/// The map is established before the supervisor is published, so a published
/// sandbox always has a fully mapped user namespace. By the time the caller
/// holds a [`PendingLaunch`], `/proc/<pid>/ns/user` is mapped, the ordering a
/// network stack's helper relies on when it enters the namespace.
///
/// The arguments are [`fork_launch`]'s.
fn start_launch(
    plan: &LaunchPlan,
    observe: bool,
    gated: bool,
    terminal: Option<&Terminal>,
    cgroup_procs: Option<BorrowedFd<'_>>,
    join: Option<JoinTarget<'_>>,
    progress: &mut dyn FnMut(Progress),
) -> Result<ParentSide, Error> {
    progress(Progress::Launching);
    let parent = fork_launch(plan, observe, gated, terminal, cgroup_procs, join)?;
    delegate_identity_map(plan, &parent)?;
    Ok(parent)
}

/// Establishes a range-mapped launch's identity map through its delegate.
///
/// A no-op for the single-identity tier, which carries no gate. For a range
/// tier, [`release`] waits for stage A's ready byte (sent once it has unshared
/// and swept), applies the resolved map against stage A's pid, and releases the
/// stage with the go byte.
///
/// Anything short of that ends stage A, which [`release`] does too. If
/// stage A exited before signalling ready, the report pipe holds the true cause
/// and is read for it. If the delegate failed, its own error is returned: the
/// delegate ran caller-side, so the better diagnostic is already in hand.
/// Either way stage A had not forked anything yet, so nothing else of the
/// launch exists.
///
/// The wait for the ready byte has no deadline, deliberately, like a first
/// launch's other reads of its own stages: [`read_report`] and
/// [`receive_supervisor`]. The gate's far end belongs to stage A alone, which
/// sends what is awaited or exits, and its exit closes the end. Only a stage
/// blocked in the kernel holds it open, a mount against an unresponsive server
/// for instance, and the launch then waits as long as that mount does. The
/// control socket's far end has a second holder, the init, which is why
/// [`receive_supervisor`] watches stage A's exit as well. A further command's
/// launch is bounded besides; see [`JOIN_PATIENCE`].
fn delegate_identity_map(plan: &LaunchPlan, parent: &ParentSide) -> Result<(), Error> {
    let Some(gate) = &parent.map_gate else {
        return Ok(());
    };
    let IdentityPlan::Ranged { mapper, map } = &plan.identity else {
        // fork_launch creates the gate only for a ranged plan.
        return Ok(());
    };

    // The map is written against stage A: the process that unshared, so the
    // process whose /proc map files name the new namespace.
    let Err(failure) = release(gate.as_fd(), &parent.stage, mapper.as_ref(), map) else {
        return Ok(());
    };
    // Stage A is gone, or was blocked at the gate in an unmapped namespace, and
    // in neither case had it forked anything. A record it wrote before it
    // exited stays in the report pipe.
    Err(unreleased(failure, &parent.report_read, Labels::of(plan)))
}

/// The launch's error where the map gate did not release stage A, which
/// [`release`] has ended: read from the report pipe where stage A exited
/// before reaching the gate.
fn unreleased(failure: Unreleased, report: &OwnedFd, labels: Labels<'_>) -> Error {
    match failure {
        // Stage A exited before reaching the gate, the one way it ends one
        // without a ready byte, since it reports through the report pipe and
        // never on the gate. The pipe holds the step that failed, and no
        // target, since nothing that creates one had been forked.
        Unreleased::EarlyRecord(_) | Unreleased::ChildLost => {
            match read_report(report, &mut Vec::new(), 0, None) {
                Ok(Report::SetupFailed(failure)) => failure.into_error(labels),
                // Read without a deadline, the report never stalls.
                Ok(Report::ExecSucceeded | Report::Held | Report::Stalled(_)) => {
                    Error::SupervisorLost
                }
                Err(err) => err,
            }
        }
        Unreleased::Io(errno) => launch_channel_error(errno),
        // The delegate's error supersedes stage A's report record.
        Unreleased::Map(err) => Error::IdentityMap(err),
    }
}

/// Ends a launch this side is giving up on: kills the supervisor and the launch
/// stage, reaps the stage, and waits for the supervisor to exit.
///
/// With a PID namespace the supervisor is the init, whose exit takes every
/// process of the sandbox with it; without one it is the command process. Once
/// this returns, the targets the setup reported creating are bound by no
/// process of this launch, which is what lets the caller remove them.
fn abort_launch(stage: &Forked, supervisor: &OwnedFd) {
    let _ = process::pidfd_send_signal(supervisor, Signal::KILL);
    stage.kill();
    let _ = stage.reap();
    let _ = await_exit(supervisor.as_fd());
}

/// Ends a launch as a panic leaves it, through [`abort_launch`], when it is
/// dropped without being [disarmed](Self::disarm).
///
/// Held across each call into the caller's observer once the supervisor is in
/// hand, which is the only code of the caller's a launch runs between its fork
/// and its return. Everything the launch holds there, the stage, the
/// supervisor's pidfd and its channels, does nothing when dropped, so an
/// observer that panicked would leave the command running out of the caller's
/// reach, the stage unreaped, and what the launch created in the root bound.
///
/// Where the setup's report is still unread, it is read once the launch is
/// gone, for the targets it reports creating, which are free then: the caller
/// of the launch removes them as the panic passes it.
struct EndOnUnwind<'a> {
    stage: &'a Forked,
    supervisor: &'a OwnedFd,
    /// The setup's report, where it is unread, the list the targets it
    /// reports go in, and the number of the plan's ops.
    report: Option<(&'a OwnedFd, &'a mut Vec<CreatedTarget>, usize)>,
}

impl EndOnUnwind<'_> {
    /// Lets the launch go on, the observer having returned.
    ///
    /// This is what tells the observer's panic from one already unwinding this
    /// thread, which `std::thread::panicking` does not: a cleanup command run as
    /// something drops is launched under such a panic, and is not to be ended.
    fn disarm(self) {
        // It holds references alone, so nothing is leaked.
        std::mem::forget(self);
    }
}

impl Drop for EndOnUnwind<'_> {
    fn drop(&mut self) {
        abort_launch(self.stage, self.supervisor);
        if let Some((report, created, ops)) = self.report.take() {
            let _ = read_report(report, created, ops, None);
        }
    }
}

/// Reports the milestone `event` to `progress` under `ending`.
fn milestone(progress: &mut dyn FnMut(Progress), event: Progress, ending: EndOnUnwind<'_>) {
    progress(event);
    ending.disarm();
}

/// Launches the sandbox and blocks until the command is executing.
///
/// Returns once the report pipe settles: end-of-file means every setup step
/// succeeded and `execve` replaced the command process's image, and a failure
/// record means a step failed and is returned as the typed error. A terminal
/// launch returns the caller's end of the pseudoterminal beside the launched
/// sandbox; every other launch returns `None` for it.
///
/// `created` receives the file-bind targets the setup reported creating. After
/// success they are the running sandbox's, free once its supervisor has exited.
/// After an error it holds them only where the supervisor is known to have
/// exited, so what it holds then is free at once: a launch whose supervisor was
/// never published may have left a process running that this side cannot name,
/// and one whose init's pidfd did not arrive has an end this side cannot wait
/// for, and the targets of either are left where they are.
///
/// `join` names the process holding a running sandbox's namespaces, where the
/// launch is a further command joining it; see [`fork_launch`]. The launch
/// stage then supervises the command from outside, as it does without a PID
/// namespace, and the handle anchors on the command.
pub(crate) fn spawn(
    plan: &LaunchPlan,
    observe: bool,
    terminal: Option<&Terminal>,
    cgroup_procs: Option<BorrowedFd<'_>>,
    join: Option<JoinTarget<'_>>,
    progress: &mut dyn FnMut(Progress),
    created: &mut Vec<CreatedTarget>,
) -> Result<(Launched, Option<OwnedFd>), Error> {
    // A further command's launch is bounded from before its fork; see
    // `JOIN_PATIENCE`. A clock that cannot express the bound leaves it
    // unbounded, as a first launch is.
    let deadline = join.and_then(|_| Instant::now().checked_add(JOIN_PATIENCE));
    let mut parent = start_launch(plan, observe, false, terminal, cgroup_procs, join, progress)?;
    let received = receive_supervisor(&parent.host_sock, &parent.stage, deadline);
    if let Ok(publication) = &received
        && let Some(foreground) = &mut parent.foreground
    {
        foreground.lent_to(publication.pid());
    }
    if let Ok(Publication::Received(pidfd, _)) = &received {
        let ending = EndOnUnwind {
            stage: &parent.stage,
            supervisor: pidfd,
            report: Some((&parent.report_read, &mut *created, plan.ops.len())),
        };
        milestone(progress, Progress::Supervised, ending);
    }
    let report = read_report(&parent.report_read, created, plan.ops.len(), deadline);

    match (report, received) {
        // The command is running and the supervisor is published. A terminal
        // launch's primary was sent before the command was forked, so it is
        // already waiting on the channel.
        (Ok(Report::ExecSucceeded), Ok(Publication::Received(pidfd, pid))) => {
            let primary = receive_primary(&parent, &pidfd)?;
            let ending = EndOnUnwind {
                stage: &parent.stage,
                supervisor: &pidfd,
                report: None,
            };
            milestone(progress, Progress::Executing, ending);
            Ok((
                Launched {
                    pidfd,
                    pid,
                    control: parent.host_sock,
                    status: parent.status_read,
                    stdout: parent.stdout,
                    stderr: parent.stderr,
                    reap: reap_after(plan.pid_namespace && join.is_none(), parent.stage),
                    foreground: parent.foreground,
                    #[cfg(feature = "hardening")]
                    seccomp_reports: parent.seccomp_reports,
                },
                primary,
            ))
        }
        // A setup step failed. Every stage at or below the failure has
        // exited, and a supervisor above it exits as soon as it observes the
        // exit, so the launch stage is reapable and the supervisor's exit is
        // near.
        (Ok(Report::SetupFailed(failure)), received) => {
            match &received {
                Ok(Publication::Received(pidfd, _)) => {
                    let _ = parent.stage.reap();
                    let _ = await_exit(pidfd.as_fd());
                }
                // A supervisor this process cannot wait for is asked to end
                // too, in case it has not observed the failure yet.
                Ok(Publication::Unreceived(_)) => {
                    end_unreceived(&parent.stage, &parent.host_sock, plan, created);
                }
                // Unpublished, the supervisor is the launch stage's to have
                // ended, which it does before reporting its own failure, so
                // every process of the launch is gone.
                Err(_) => {
                    parent.stage.kill();
                    let _ = parent.stage.reap();
                }
            }
            Err(failure.into_error(Labels::of(plan)))
        }
        // The report pipe reached end-of-file, so every setup step succeeded,
        // but the supervisor is not in hand. Either the launch stage exited
        // before sending it, leaving whatever it forked to run on, or this
        // process could not receive it, and the launch is ended.
        (Ok(Report::ExecSucceeded), received) => {
            give_up(&parent.stage, &parent.host_sock, &received, plan, created);
            Err(match received {
                Err(err) => err,
                Ok(_) => Error::SupervisorUnreceived,
            })
        }
        // A further command did not reach its exec within its bound: held up,
        // as a process of the sandbox that stops it does. The launch is torn
        // down, the command with it where its pidfd is in hand. Where a step
        // had failed by then, that is why it did not.
        (Ok(Report::Stalled(failure)), received) => {
            give_up(&parent.stage, &parent.host_sock, &received, plan, created);
            Err(match failure {
                Some(failure) => failure.into_error(Labels::of(plan)),
                None => join_stalled(),
            })
        }
        // An ungated launch holds no command at a gate, so a held record is a
        // broken protocol, as an unreadable report is. Unsupervisable; tear the
        // launch down rather than leave it running blind.
        (Ok(Report::Held), received) => {
            give_up(&parent.stage, &parent.host_sock, &received, plan, created);
            Err(launch_channel_error(Errno::PROTO))
        }
        (Err(err), received) => {
            give_up(&parent.stage, &parent.host_sock, &received, plan, created);
            Err(err)
        }
    }
}

/// Tears down a launch that will not be handed out, keeping in `created` only
/// what is free once it is gone.
///
/// With the supervisor's pidfd in hand, [`abort_launch`] ends the whole launch.
/// With only the control socket, [`end_unreceived`] does. With neither, the
/// launch stage is killed, and the control socket still asks a supervisor it
/// forked and did not publish to end the sandbox: an init, which holds the
/// socket for as long as it supervises. Without a PID namespace the stage is
/// the supervisor, and a command it forked may run on.
///
/// A gated launch's caller drops its proceed gate first, so that a command held
/// at the gate is released into failing rather than left waiting there.
fn give_up(
    stage: &Forked,
    control: &OwnedFd,
    received: &Result<Publication, Error>,
    plan: &LaunchPlan,
    created: &mut Vec<CreatedTarget>,
) {
    match received {
        Ok(Publication::Received(pidfd, _)) => abort_launch(stage, pidfd),
        Ok(Publication::Unreceived(_)) => end_unreceived(stage, control, plan, created),
        Err(_) => {
            ask_to_end(control);
            stage.kill();
            let _ = stage.reap();
            created.clear();
        }
    }
}

/// Asks the supervisor at the far end of the control socket `control`, if
/// one holds it, to end the sandbox, with [`CONTROL_END`]. A supervisor
/// already gone answers `EPIPE`, which ends nothing more, and one still busy
/// with the launch acts on the request once it supervises.
fn ask_to_end(control: &OwnedFd) {
    let _ = frame::retry_on_intr!(rustix::net::send(
        control,
        &[CONTROL_END],
        SendFlags::NOSIGNAL
    ));
}

/// Ends a launch whose supervisor was published but whose pidfd this process
/// could not receive, keeping in `created` only what is free once it returns.
///
/// The supervisor runs and supervises, and the control socket is the one
/// channel to it left, so [`CONTROL_END`] asks it to end
/// the sandbox, as a hangup does under
/// [`stop_with_caller`](crate::CageBuilder::stop_with_caller). The init exits,
/// and its exit ends every process of the namespace. Without a PID namespace
/// the supervisor is the launch stage itself, which kills the command,
/// collects it and exits, and so is not killed here: killed, it would leave
/// the command running with no supervisor at all. A supervisor still busy
/// with the launch acts on the request once it supervises, and a gated
/// command reaches that point only once its proceed gate has closed, which is
/// why the gated caller drops it first.
///
/// The launch stage is then reaped. Without a PID namespace that is the
/// supervisor's exit, so every target is free; with one, the init's exit
/// cannot be awaited without its pidfd, and the targets are left where they
/// are.
fn end_unreceived(
    stage: &Forked,
    control: &OwnedFd,
    plan: &LaunchPlan,
    created: &mut Vec<CreatedTarget>,
) {
    ask_to_end(control);
    let _ = stage.reap();
    if plan.pid_namespace {
        created.clear();
    }
}

/// A launched sandbox held at the gate before `execve`, the seam at which a
/// caller attaches a userspace network stack to the sandbox's network
/// namespace.
///
/// Every setup step is behind the command, and the supervisor is published, so
/// [`netns_pid`] is a live process and a valid target for `/proc/<pid>/ns/net`;
/// the command has not yet run. [`proceed`] releases it, and dropping the
/// handle without proceeding tears the launch down through [`abandon`].
///
/// [`netns_pid`]: PendingLaunch::netns_pid
/// [`proceed`]: PendingLaunch::proceed
/// [`abandon`]: PendingLaunch::abandon
pub(crate) struct PendingLaunch {
    /// The launch stage, reaped at proceed or abandon.
    stage: Forked,
    /// Pidfd of the supervisor: the kill handle, and the process whose
    /// network namespace a stack attaches to.
    pidfd: OwnedFd,
    /// The supervisor's host pid, in every sandbox namespace.
    pid: u32,
    /// Caller end of the control socket.
    host_sock: OwnedFd,
    /// Read end of the report pipe, read again once the command is released.
    report_read: OwnedFd,
    /// Read end of the status pipe.
    status_read: OwnedFd,
    /// Read end of the captured standard output, when observing.
    stdout: Option<OwnedFd>,
    /// Read end of the captured standard error, when observing.
    stderr: Option<OwnedFd>,
    /// Caller end of the proceed gate: a byte releases the command.
    proceed: OwnedFd,
    /// The plan launched: whether the sandbox has its own PID namespace, which
    /// decides the reap; its network; and the labels a setup step that fails
    /// after release is named by.
    plan: Arc<LaunchPlan>,
    /// The caller's terminal, where the launch lent the sandbox its
    /// foreground. Handed to the running handle at proceed, and handed back
    /// when the launch fails or is abandoned.
    foreground: Option<Foreground>,
    /// The receiving end of the seccomp filter's reports, where they are made:
    /// the listener thread waits for the listener the command stage sends once
    /// it is released.
    #[cfg(feature = "hardening")]
    seccomp_reports: Option<SeccompReports>,
}

/// Launches the sandbox but holds the command at the gate before `execve`,
/// returning once the command is there.
///
/// The command says it is held only with every step ahead of the gate behind
/// it: the sandbox's namespaces and mounts are in place, and a terminal's
/// primary is sent. A setup failure before that (a denied `unshare`, a refused
/// mount) surfaces here as the typed error; one after it (the command's nested
/// user namespace, the identity switch, the hardening, the exec) is deferred to
/// [`PendingLaunch::proceed`], where the report is read again.
///
/// With a PID namespace the init supervises the held command, except under a
/// range map. There the init is the delegate for the command's nested identity
/// map, and waits at that map's gate, which the command reaches only once it
/// is released; it supervises from then on.
///
/// `created` as for [`spawn`]. Every target is reported before the command is
/// held, so a pending launch has them all.
pub(crate) fn spawn_pending(
    plan: &Arc<LaunchPlan>,
    observe: bool,
    terminal: Option<&Terminal>,
    cgroup_procs: Option<BorrowedFd<'_>>,
    progress: &mut dyn FnMut(Progress),
    created: &mut Vec<CreatedTarget>,
) -> Result<(PendingLaunch, Option<OwnedFd>), Error> {
    let mut parent = start_launch(plan, observe, true, terminal, cgroup_procs, None, progress)?;
    let proceed = parent
        .proceed
        .take()
        .expect("a gated launch carries a proceed gate");

    let (pidfd, pid) = match receive_supervisor(&parent.host_sock, &parent.stage, None) {
        Ok(Publication::Received(pidfd, pid)) => (pidfd, pid),
        // Not in hand. The record says why where a setup step failed, and the
        // launch is torn down either way. The proceed gate goes first, so a
        // command held at it, or on its way there, fails at it rather than
        // waiting on a gate whose only other end is this function's.
        received => {
            drop(proceed);
            if let Ok(publication) = &received
                && let Some(foreground) = &mut parent.foreground
            {
                foreground.lent_to(publication.pid());
            }
            let failed = match read_report(&parent.report_read, created, plan.ops.len(), None) {
                Ok(Report::SetupFailed(failure)) => Some(failure.into_error(Labels::of(plan))),
                _ => None,
            };
            match &received {
                // The supervisor was never published because a setup step
                // failed before the command was forked, or because the launch
                // stage failed to publish it and ended what it had forked
                // before saying so. Every process of the launch is gone, and
                // with them whatever held its targets.
                Err(_) if failed.is_some() => {
                    parent.stage.kill();
                    let _ = parent.stage.reap();
                }
                _ => give_up(&parent.stage, &parent.host_sock, &received, plan, created),
            }
            return Err(match (failed, received) {
                (Some(err), _) | (None, Err(err)) => err,
                (None, Ok(_)) => Error::SupervisorUnreceived,
            });
        }
    };
    if let Some(foreground) = &mut parent.foreground {
        foreground.lent_to(pid);
    }
    let ending = EndOnUnwind {
        stage: &parent.stage,
        supervisor: &pidfd,
        report: Some((&parent.report_read, &mut *created, plan.ops.len())),
    };
    milestone(progress, Progress::Supervised, ending);

    match read_report(&parent.report_read, created, plan.ops.len(), None) {
        Ok(Report::Held) => {}
        // With the proceed gate still shut no command has been released, so a
        // failure is a step before the gate, and the supervisor exits on it.
        Ok(Report::SetupFailed(failure)) => {
            let _ = parent.stage.reap();
            let _ = await_exit(pidfd.as_fd());
            return Err(failure.into_error(Labels::of(plan)));
        }
        // Every process of the launch let go of the report without a word: the
        // command never reached its gate, and nothing says why. Read without a
        // deadline, the report never stalls.
        Ok(Report::ExecSucceeded | Report::Stalled(_)) => {
            abort_launch(&parent.stage, &pidfd);
            return Err(Error::SupervisorLost);
        }
        Err(err) => {
            abort_launch(&parent.stage, &pidfd);
            return Err(err);
        }
    }

    // The primary was sent before the command reached its gate, so a held
    // launch's is already waiting on the channel. Nothing writes to the
    // terminal while the launch is held, and the caller attaches its network
    // stack and proceeds with the primary already in hand.
    let primary = receive_primary(&parent, &pidfd)?;
    Ok((
        PendingLaunch {
            stage: parent.stage,
            pidfd,
            pid,
            host_sock: parent.host_sock,
            report_read: parent.report_read,
            status_read: parent.status_read,
            stdout: parent.stdout,
            stderr: parent.stderr,
            proceed,
            plan: Arc::clone(plan),
            foreground: parent.foreground,
            #[cfg(feature = "hardening")]
            seccomp_reports: parent.seccomp_reports,
        },
        primary,
    ))
}

impl PendingLaunch {
    /// The supervisor's host pid: a process in the sandbox's network
    /// namespace, the target for `/proc/<pid>/ns/net`.
    pub(crate) fn netns_pid(&self) -> u32 {
        self.pid
    }

    /// The network the sandbox was built with.
    pub(crate) fn network(&self) -> Network {
        self.plan.network
    }

    /// The handled mask of the launch's Landlock network grants, zero where it
    /// has none.
    #[cfg(all(feature = "hardening", feature = "netstack"))]
    pub(crate) fn landlock_net_handled(&self) -> u64 {
        self.plan.hardening.landlock_net_handled
    }

    /// The supervisor's pidfd.
    pub(crate) fn supervisor(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// The pidfd of the init of the sandbox's PID namespace, which is the
    /// supervisor, or `None` where the sandbox shares the caller's.
    #[cfg(feature = "netstack")]
    pub(crate) fn init(&self) -> Option<BorrowedFd<'_>> {
        self.plan.pid_namespace.then(|| self.supervisor())
    }

    /// Releases the gated command and blocks until it is executing, returning
    /// the launched sandbox or the typed setup error.
    ///
    /// Once this returns an error, the supervisor has exited.
    pub(crate) fn proceed(self, progress: &mut dyn FnMut(Progress)) -> Result<Launched, Error> {
        // Release the command: any byte is the go signal. A failed send means
        // every process of the launch that held the gate is already gone, the
        // command among them, and the report read below says why where a setup
        // step did.
        let released = frame::write_full(self.proceed.as_fd(), &[PROCEED_BYTE]).is_ok();
        drop(self.proceed);

        // Every created target was reported before the command was held, so a
        // record naming one now is a broken protocol.
        match read_report(&self.report_read, &mut Vec::new(), 0, None) {
            // The report's end alone is the exec's success. A command that was
            // gone before its release ended the report too.
            Ok(Report::ExecSucceeded) if !released => {
                abort_launch(&self.stage, &self.pidfd);
                Err(Error::SupervisorLost)
            }
            Ok(Report::ExecSucceeded) => {
                // Every target was reported before the command was held.
                let ending = EndOnUnwind {
                    stage: &self.stage,
                    supervisor: &self.pidfd,
                    report: None,
                };
                milestone(progress, Progress::Executing, ending);
                Ok(Launched {
                    pidfd: self.pidfd,
                    pid: self.pid,
                    control: self.host_sock,
                    status: self.status_read,
                    stdout: self.stdout,
                    stderr: self.stderr,
                    reap: reap_after(self.plan.pid_namespace, self.stage),
                    foreground: self.foreground,
                    #[cfg(feature = "hardening")]
                    seccomp_reports: self.seccomp_reports,
                })
            }
            Ok(Report::SetupFailed(failure)) => {
                let _ = self.stage.reap();
                let _ = await_exit(self.pidfd.as_fd());
                Err(failure.into_error(Labels {
                    // The cgroup is joined before the launch is held, so
                    // no step after release names it.
                    cgroup_parent: None,
                    ..Labels::of(&self.plan)
                }))
            }
            // Read without a deadline, the report never stalls.
            Ok(Report::Held | Report::Stalled(_)) => {
                abort_launch(&self.stage, &self.pidfd);
                Err(launch_channel_error(Errno::PROTO))
            }
            Err(err) => {
                abort_launch(&self.stage, &self.pidfd);
                Err(err)
            }
        }
    }

    /// Kills the supervisor and the launch stage, as something outside the
    /// library would, and returns once both have exited and nothing holds the
    /// proceed gate. The stage is left to reap.
    #[cfg(test)]
    pub(crate) fn kill_outright(&self) {
        let _ = rustix::process::pidfd_send_signal(&self.pidfd, rustix::process::Signal::KILL);
        self.stage.kill();
        let _ = await_exit(self.pidfd.as_fd());
        let _ = await_exit(self.stage.pidfd());
    }

    /// Tears the pending launch down: kills the supervisor, reaps the launch
    /// stage, and waits for the supervisor to exit. The gated command ends with
    /// its supervisor — with a PID namespace the kernel tears the namespace
    /// down, and without one the supervisor pidfd is the command process
    /// itself.
    pub(crate) fn abandon(self) {
        abort_launch(&self.stage, &self.pidfd);
    }
}

/// How long a further command's launch waits, from before its fork, for the
/// command to reach its exec.
///
/// A further command is forked into a running sandbox, whose processes see it
/// there and, without Landlock's signal scope, can signal it. One that stops
/// it before its exec would hold its launch, and the caller with it, for as
/// long as it stayed stopped: a caller serving several commands from one
/// thread, as `fcage --serve` does, would serve nothing else meanwhile. A
/// first launch has nothing in its sandbox yet to do that, and is not bounded.
/// A further command's setup costs about a millisecond, its exec included, so
/// a launch that reaches the bound has been held up. The command and its
/// launch stage are then killed, and the launch fails at
/// [`SetupStep::JoinSandbox`] with `ETIMEDOUT`; see [`join_stalled`].
pub(crate) const JOIN_PATIENCE: Duration = Duration::from_secs(10);

/// Written out as ten seconds in `Running::exec`'s documentation, in `fcage`'s
/// session module, and in the guide's chapter on driving `fcage` from a
/// program and the changelog.
const _: () = assert!(JOIN_PATIENCE.as_secs() == 10);

/// The failure of a further command's launch that did not reach its exec
/// within [`JOIN_PATIENCE`].
fn join_stalled() -> Error {
    Error::Setup {
        step: SetupStep::JoinSandbox,
        source: std::io::Error::from_raw_os_error(Errno::TIMEDOUT.raw_os_error()),
        detail: None,
    }
}

/// What the launch stage's publication of the supervisor delivered to this
/// process.
enum Publication {
    /// The supervisor's pidfd and its host pid.
    Received(OwnedFd, u32),
    /// The supervisor's host pid alone. The stage published the supervisor,
    /// which runs and supervises, but its pidfd did not arrive: the kernel
    /// installs a descriptor passed over a socket only where the receiver has
    /// a number free for it under `RLIMIT_NOFILE` and the system's file limit,
    /// and where no security module refuses it, and otherwise delivers the
    /// message without it. The control socket is then the one way left to
    /// reach the supervisor; see [`end_unreceived`].
    Unreceived(u32),
}

impl Publication {
    /// The supervisor's host pid.
    fn pid(&self) -> u32 {
        match self {
            Publication::Received(_, pid) | Publication::Unreceived(pid) => *pid,
        }
    }
}

/// Receives the supervisor's pidfd and host pid from the launch stage `stage`.
///
/// The stage sends one seqpacket message: the pid as four little-endian
/// bytes, with the pidfd attached as `SCM_RIGHTS` ancillary data. A closed
/// socket without the message means the stage exited before publishing, and
/// is [`Error::SupervisorLost`]. A whole message without the pidfd means the
/// stage published it and this process could not receive it, which is
/// [`Publication::Unreceived`].
///
/// The socket need not close with the stage, though. Its far end is the
/// control socket, which a sandbox's init holds for as long as it supervises,
/// to read the caller's requests, and never sends on. So the wait watches the
/// stage's pidfd beside it, through [`channel::wait`]: the stage's exit with no
/// message on the socket is [`Error::SupervisorLost`] as well, and a message
/// sent before the exit is received.
///
/// A `deadline` bounds the wait for a further command's launch; its passing is
/// the join's failure; see [`JOIN_PATIENCE`].
fn receive_supervisor(
    sock: &OwnedFd,
    stage: &Forked,
    deadline: Option<Instant>,
) -> Result<Publication, Error> {
    match channel::wait(sock.as_fd(), PollFlags::IN, stage, deadline)
        .map_err(launch_channel_error)?
    {
        Waited::Ready => {}
        Waited::Exited => return Err(Error::SupervisorLost),
        Waited::TimedOut => return Err(join_stalled()),
    }
    let mut payload = [0u8; 4];
    let (bytes, pidfd) =
        frame::recv_with_fd(sock.as_fd(), &mut payload).map_err(launch_channel_error)?;
    if bytes != payload.len() {
        // A short message means the stage died before publishing the
        // supervisor. A descriptor a truncated message still carried is
        // dropped with it here.
        return Err(Error::SupervisorLost);
    }
    let pid = u32::from_le_bytes(payload);
    Ok(match pidfd {
        Some(pidfd) => {
            let mut pidfd = reopened(pidfd, pid);
            // Kept off a standard number where a number above them is free;
            // see `above_stdio`.
            let _ = above_stdio(&mut pidfd);
            Publication::Received(pidfd, pid)
        }
        None => Publication::Unreceived(pid),
    })
}

/// The supervisor's pidfd opened by this process, in place of `sent`, the one the
/// launch stage opened, or `sent` where that cannot be done.
///
/// An open file keeps the credentials it was opened with for as long as it is
/// open, and a process's session keyring is among its credentials. The stage's
/// is the sandbox's own, so `sent` would keep that charged against the calling
/// user's key quota after the sandbox has ended, until the caller drops its
/// handle.
///
/// `pid` names the supervisor for as long as the supervisor has not exited, which
/// `sent` answers. One that had not exited after the open was the process the open
/// named.
fn reopened(sent: OwnedFd, pid: u32) -> OwnedFd {
    let opened = i32::try_from(pid)
        .ok()
        .and_then(process::Pid::from_raw)
        .and_then(|pid| process::pidfd_open(pid, process::PidfdFlags::empty()).ok());
    // Asked after the open, and only a process known to run counts.
    let runs = is_running(sent.as_fd());
    opened.filter(|_| runs).unwrap_or(sent)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use rustix::pipe::{self, PipeFlags};
    use rustix::process::{Pid, PidfdFlags};

    use super::super::protocol::SetupFailure;
    use super::*;

    /// A process of this test's own, as a launch holds its stage: `sleep 30`,
    /// or one that has exited and been reaped where `exited` asks.
    fn a_stage(exited: bool) -> (Forked, std::process::Child) {
        let program = if exited { "true" } else { "sleep" };
        let mut child = std::process::Command::new(program)
            .arg("30")
            .spawn()
            .expect("the process starts");
        let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid")).expect("a pid");
        let pidfd = process::pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd opens");
        if exited {
            child.wait().expect("the process exits");
        }
        (Forked::new(pid, pidfd), child)
    }

    /// The control socket, as the launch makes it: the caller's end, and the
    /// sandbox's, which the test holds as an init would.
    fn a_control_socket() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("the pair is made")
    }

    /// [`receive_supervisor`] on another thread, its answer back within a
    /// patience far above what it takes, so a wait that never ends fails the
    /// test rather than hanging it.
    fn received_within(
        host: OwnedFd,
        stage: Forked,
        deadline: Option<Instant>,
    ) -> Result<Publication, Error> {
        let (sent, answer) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(receive_supervisor(&host, &stage, deadline));
        });
        answer
            .recv_timeout(Duration::from_secs(10))
            .expect("the wait ends")
    }

    #[cfg(feature = "hardening")]
    #[test]
    fn a_process_another_thread_forks_keeps_no_launch_waiting() {
        use std::sync::atomic::{AtomicBool, Ordering};

        if !ferroday_cage_testkit::require::seccomp() {
            return;
        }
        // A worker the caller forks and keeps, forked at any moment of a launch,
        // holds a copy of every descriptor the caller had at that moment. Each
        // here outlives all of the launches, or the patience the test has.
        const LAUNCHES: usize = 100;
        const WORKERS: usize = 1000;
        let done = AtomicBool::new(false);
        let restriction = crate::Restriction::builder()
            .command("/bin/echo")
            .arg("ran")
            .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
            .build()
            .expect("a seccomp policy alone makes a restriction");
        std::thread::scope(|scope| {
            let forking = scope.spawn(|| {
                let mut workers = Vec::new();
                while !done.load(Ordering::Relaxed) && workers.len() < WORKERS {
                    // SAFETY: the child makes raw syscalls alone, and ends in one.
                    match unsafe { sys::fork_with_pidfd() }.expect("the worker forks") {
                        PidfdFork::Child => sys::in_child(|| {
                            let _ = rustix::event::poll(
                                &mut [],
                                Some(&rustix::event::Timespec {
                                    tv_sec: 60,
                                    tv_nsec: 0,
                                }),
                            );
                            sys::exit_group(0)
                        }),
                        PidfdFork::ParentOf(worker) => workers.push(worker),
                    }
                    std::thread::sleep(Duration::from_micros(500));
                }
                while !done.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                for worker in workers {
                    worker.kill();
                    worker.reap().expect("the worker is reaped");
                }
            });
            let started = Instant::now();
            for _ in 0..LAUNCHES {
                let output = restriction.output().expect("the restriction launches");
                assert_eq!(output.stdout, b"ran\n");
            }
            let took = started.elapsed();
            done.store(true, Ordering::Relaxed);
            forking.join().expect("the workers end");
            assert!(took < Duration::from_secs(30), "{took:?}");
        });
    }

    /// What [`receive_pipes`] answers for a stage that sent `message` with `fds`.
    fn received_pipes(message: &[u8], fds: &[BorrowedFd<'_>]) -> Result<CallerPipes, Error> {
        let (host, cage) = a_control_socket();
        let (stage, _child) = a_stage(true);
        frame::send_with_fds(cage.as_fd(), message, fds).expect("the message is sent");
        let labels = Labels {
            ops: &[],
            rlimits: &[],
            #[cfg(feature = "hardening")]
            landlock: &[],
            exec: "",
            cgroup_parent: None,
        };
        receive_pipes(&host, &stage, true, labels)
    }

    #[test]
    fn a_stage_that_makes_no_pipes_says_why_on_the_control_socket() {
        use super::super::protocol::encode_pipes_failure;

        let step = encode_pipes_failure(Some(SetupStep::ResetSignals), Errno::INVAL);
        assert!(matches!(
            received_pipes(&step, &[]),
            Err(Error::Setup { step: SetupStep::ResetSignals, source, .. })
                if source.raw_os_error() == Some(Errno::INVAL.raw_os_error())
        ));
        let limit = Some(Errno::MFILE.raw_os_error());
        let unmade = encode_pipes_failure(None, Errno::MFILE);
        assert!(matches!(
            received_pipes(&unmade, &[]),
            Err(Error::Spawn { source }) if source.raw_os_error() == limit
        ));
        // Fewer than were sent: this process had no room for the rest.
        let null = std::fs::File::open("/dev/null").expect("the null device opens");
        assert!(matches!(
            received_pipes(&[0u8; PIPES_LEN], &[null.as_fd()]),
            Err(Error::Spawn { source }) if source.raw_os_error() == limit
        ));
        assert!(received_pipes(&[0u8; PIPES_LEN], &[null.as_fd(); 4]).is_ok());
    }

    #[test]
    fn a_stage_gone_without_publishing_is_a_lost_supervisor_while_an_init_holds_the_socket() {
        // The sandbox's end stays open, as the init the stage forked holds it.
        let (host, _init) = a_control_socket();
        let (stage, _) = a_stage(true);
        assert!(matches!(
            received_within(host, stage, None),
            Err(Error::SupervisorLost)
        ));
    }

    #[test]
    fn a_publication_sent_before_the_stage_exits_is_received() {
        let (host, cage) = a_control_socket();
        let (stage, _) = a_stage(true);
        let (supervisor, _) = a_stage(true);
        frame::send_with_fd(cage.as_fd(), &7u32.to_le_bytes(), supervisor.pidfd())
            .expect("the publication is sent");
        assert!(matches!(
            received_within(host, stage, None),
            Ok(Publication::Received(_, 7))
        ));
    }

    #[test]
    fn a_publication_not_made_by_the_deadline_is_a_stalled_join() {
        let (host, _init) = a_control_socket();
        let (stage, mut child) = a_stage(false);
        let deadline = Instant::now().checked_add(Duration::from_millis(50));
        let received = received_within(host, stage, deadline);
        let _ = child.kill();
        let _ = child.wait();
        assert!(matches!(
            received,
            Err(Error::Setup { step: SetupStep::JoinSandbox, source, .. })
                if source.raw_os_error() == Some(Errno::TIMEDOUT.raw_os_error())
        ));
    }

    #[test]
    fn a_report_not_settled_by_the_deadline_is_stalled() {
        // A writer holds the pipe open, as a further command its own sandbox
        // stopped does, and writes nothing.
        let (read, _held) = pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe is made");
        let deadline = Instant::now().checked_add(Duration::from_millis(50));
        assert!(matches!(
            read_report(&read, &mut Vec::new(), 0, deadline),
            Ok(Report::Stalled(None))
        ));
    }

    #[test]
    fn a_failure_read_before_the_deadline_is_kept_where_the_report_does_not_end() {
        // A process of the launch holds the pipe open past the failure's report.
        let (read, held) = pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe is made");
        super::super::protocol::report(held.as_fd(), SetupStep::PlaceFile, Errno::IO, 1);
        let deadline = Instant::now().checked_add(Duration::from_millis(50));
        let failure = SetupFailure {
            step: SetupStep::PlaceFile,
            errno: Errno::IO.raw_os_error(),
            detail: 1,
        };
        assert!(matches!(
            read_report(&read, &mut Vec::new(), 0, deadline),
            Ok(Report::Stalled(Some(read))) if read == failure
        ));
    }

    /// A launch whose map gate did not release stage A fails with the step
    /// stage A reported on the report pipe, where it left before reaching the
    /// gate; with the supervisor lost where the pipe names no failure; with the
    /// wait's error where the gate or the pipe failed; and with the delegate's
    /// own error where it refused the map.
    #[test]
    fn a_stage_the_gate_did_not_release_fails_by_how_the_gate_ended() {
        let ops = [String::from("the first op")];
        let labels = Labels {
            ops: &ops,
            exec: "",
            rlimits: &[],
            cgroup_parent: None,
            #[cfg(feature = "hardening")]
            landlock: &[],
        };
        // A report pipe holding what `write` puts in it, closed behind it.
        let pipe = |write: &dyn Fn(BorrowedFd<'_>)| {
            let (read, written) = pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe is made");
            write(written.as_fd());
            read
        };
        let failed = || {
            pipe(&|fd| {
                super::super::protocol::report(fd, crate::SetupStep::PlaceFile, Errno::IO, 1);
            })
        };
        let record = [0u8; frame::RECORD_LEN];

        // Stage A reports on the pipe, never on the gate, so a record there and
        // a lost stage are read the same way.
        for failure in [Unreleased::EarlyRecord(record), Unreleased::ChildLost] {
            assert!(matches!(
                unreleased(failure, &failed(), labels),
                Error::Setup { step: crate::SetupStep::PlaceFile, source, detail }
                    if source.raw_os_error() == Some(Errno::IO.raw_os_error())
                        && detail.as_deref() == Some("the first op")
            ));
        }
        assert!(matches!(
            unreleased(Unreleased::ChildLost, &pipe(&|_| {}), labels),
            Error::SupervisorLost
        ));
        let held = pipe(&|fd| super::super::protocol::report_held(fd));
        assert!(matches!(
            unreleased(Unreleased::ChildLost, &held, labels),
            Error::SupervisorLost
        ));
        // A record this build never writes is a broken protocol.
        let broken = pipe(&|fd| {
            let _ = rustix::io::write(fd, &u32::MAX.to_le_bytes());
        });
        assert!(matches!(
            unreleased(Unreleased::ChildLost, &broken, labels),
            Error::LaunchChannel { source } if source.raw_os_error() == Some(Errno::PROTO.raw_os_error())
        ));

        assert!(matches!(
            unreleased(Unreleased::Io(Errno::CONNRESET), &failed(), labels),
            Error::LaunchChannel { source }
                if source.raw_os_error() == Some(Errno::CONNRESET.raw_os_error())
        ));
        // The delegate's error supersedes what stage A reported.
        assert!(matches!(
            unreleased(
                Unreleased::Map(crate::IdMapError::unsatisfiable("refused")),
                &failed(),
                labels,
            ),
            Error::IdentityMap(err) if err.to_string() == "refused"
        ));
    }

    #[test]
    fn a_directory_is_refused_on_every_stream_that_hands_one_over() {
        let dir = ferroday_cage_testkit::scratch::Scratch::new("stream-directory");
        let directory = || -> OwnedFd {
            std::fs::File::open(&*dir)
                .expect("the scratch directory opens")
                .into()
        };
        let file = || -> OwnedFd {
            let path = dir.join("file");
            std::fs::write(&path, b"").expect("the scratch file is writable");
            std::fs::File::open(path)
                .expect("the scratch file opens")
                .into()
        };

        // Inherited, the caller's own descriptor at the stream's number is what
        // the command receives; supplied, the descriptor given.
        let own = directory();
        assert!(matches!(
            refuse_directory("standard input", &StdioPlan::Inherit, own.as_fd()),
            Err(Error::StreamIsDirectory {
                stream: "standard input"
            })
        ));
        let supplied = StdioPlan::Fd(Arc::new(directory()));
        let unrelated = file();
        assert!(matches!(
            refuse_directory("standard output", &supplied, unrelated.as_fd()),
            Err(Error::StreamIsDirectory {
                stream: "standard output"
            })
        ));

        // A null stream hands nothing over, whatever the caller holds, and a
        // file is a stream like any other.
        assert!(refuse_directory("standard error", &StdioPlan::Null, own.as_fd()).is_ok());
        assert!(refuse_directory("standard input", &StdioPlan::Inherit, unrelated.as_fd()).is_ok());
        let file = StdioPlan::Fd(Arc::new(file()));
        assert!(refuse_directory("standard error", &file, own.as_fd()).is_ok());
    }
}
