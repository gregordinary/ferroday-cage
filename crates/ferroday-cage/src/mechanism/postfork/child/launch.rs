//! The launch stage, stage A: the short-lived process forked from the caller.
//!
//! [`stage_a`] never returns. [`run_stage_a`] is the stage in order, from the
//! scrub of the inherited signal state, through the namespaces and the identity
//! map, to the fork of the sandbox's next process, whose pidfd
//! [`publish_supervised`] sends to the caller. Where there is no PID namespace
//! the stage then stays, outside the sandbox, as that process's supervisor.

use std::convert::Infallible;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::io::Errno;
use rustix::pipe::{self, PipeFlags};
use rustix::process::{self, Pid, PidfdFlags};
use rustix::thread;

use super::super::frame;
use super::super::sys::{self, SigSet};
use super::command::stage_command;
use super::descriptors::{hold_closed_streams, sweep_fds};
use super::init::{abandon_command, stage_init};
use super::join::{CGROUP_NAMESPACE_AFTER_MOVE, join_cgroup, join_sandbox};
use super::keyring::replace_session_keyring;
use super::session::take_process_group;
use super::signals::{reset_signals, watch_children, withhold_stage};
use super::supervisor::{Role, supervise, supervisor_hygiene};
use super::userns::{
    HOST_PROCFS, NestedSeam, delegate_nested_map, delegates_nested_map, establish_identity_map,
    nested_seam, open_procfs,
};
use super::{Context, Failure, Inherited, fail};
use crate::error::SetupStep;
use crate::mechanism::protocol::{PIPES_LEN, encode_pipes_failure};

/// Stage A: the launch stage, forked directly from the caller.
///
/// Its first act is to make the launch's pipes and hand the caller the read
/// ends, on the first message of the control socket. A failure before that has
/// no report pipe to go on, and goes on that message instead.
///
/// Never returns: control ends in `execve` (via a later stage on this
/// process's path), `exit_group`, or the supervisor loop's exit.
pub(in crate::mechanism) fn stage_a(inherited: &Inherited<'_>) -> ! {
    let pipes = match make_pipes(inherited) {
        Ok(pipes) => pipes,
        Err((step, errno)) => {
            let _ = frame::send_with_fds(
                inherited.control_fd,
                &encode_pipes_failure(step, errno),
                &[],
            );
            sys::exit_group(127)
        }
    };
    let context = Context {
        inherited,
        report_fd: pipes.report.as_fd(),
        status_fd: pipes.status.as_fd(),
        capture_stdout_fd: pipes.stdout.as_ref().map(AsFd::as_fd),
        capture_stderr_fd: pipes.stderr.as_ref().map(AsFd::as_fd),
    };
    let Err(failure) = run_stage_a(&context);
    fail(&context, failure)
}

/// The write ends of the launch's pipes; see [`Context`].
struct Pipes {
    report: OwnedFd,
    status: OwnedFd,
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
}

/// Makes the launch's pipes and hands the caller their read ends, once the
/// signal state and the standard streams are the stage's own.
///
/// A failure names the step it met, or none where a pipe was not made or not
/// handed over: that is the launch short of descriptors rather than a step of
/// the setup.
fn make_pipes(inherited: &Inherited<'_>) -> Result<Pipes, (Option<SetupStep>, Errno)> {
    // Scrub the inherited signal state first: every disposition back to the
    // default. The caller's ignored dispositions would survive exec into the
    // command (a Rust caller ignores SIGPIPE, for one), and an inherited signal
    // handler running inside these no-allocation processes would violate their
    // constraints. The fork left every signal blocked until here, so neither
    // can happen.
    //
    // Every signal stays blocked. This process is in the caller's process
    // group, and where it supervises from outside it outlives the setup as the
    // command's supervisor, which must not end because a signal was sent to
    // that group, or by a process of the sandbox. Blocked from the fork on, a
    // signal that arrives waits until the supervisor ignores it, which
    // discards it; see `ignore_outside_signals`. `SIGCHLD` stays blocked too,
    // for good: the supervisor reads it from a descriptor, and one delivered
    // at its default disposition before that would be discarded.
    reset_signals(&SigSet::all()).map_err(|errno| (Some(SetupStep::ResetSignals), errno))?;

    // Every standard number the caller left closed, held before anything here
    // creates a descriptor that would land on it. Nothing above created one,
    // and the fork's pidfd is the caller's alone.
    hold_closed_streams(inherited.null_fd).map_err(|errno| (Some(SetupStep::SweepFds), errno))?;

    let unmade = |errno| (None, errno);
    let pipe = || pipe::pipe_with(PipeFlags::CLOEXEC).map_err(unmade);
    let (report, report_write) = pipe()?;
    let (status, status_write) = pipe()?;
    let captured = if inherited.observe {
        Some((pipe()?, pipe()?))
    } else {
        None
    };
    let sent = match &captured {
        Some(((stdout, _), (stderr, _))) => frame::send_with_fds(
            inherited.control_fd,
            &[0u8; PIPES_LEN],
            &[
                report.as_fd(),
                status.as_fd(),
                stdout.as_fd(),
                stderr.as_fd(),
            ],
        ),
        None => frame::send_with_fds(
            inherited.control_fd,
            &[0u8; PIPES_LEN],
            &[report.as_fd(), status.as_fd()],
        ),
    };
    sent.map_err(unmade)?;
    let (stdout, stderr) = match captured {
        Some(((_, stdout), (_, stderr))) => (Some(stdout), Some(stderr)),
        None => (None, None),
    };
    Ok(Pipes {
        report: report_write,
        status: status_write,
        stdout,
        stderr,
    })
}

/// The launch stage proper. Returns only on failure, naming the step.
fn run_stage_a(context: &Context<'_>) -> Result<Infallible, Failure> {
    let plan = context.plan;

    // The sandbox's leaf cgroup, before any namespace: every process forked
    // from here on is charged to the cgroup above it that holds the limits,
    // and the cgroup namespace the unshare below creates is rooted at the
    // leaf, below them. A joining launch's stage stays where the caller is:
    // it supervises a further command from outside the sandbox, and a kill of
    // the sandbox's tree must not take that command's supervisor with it, or
    // nothing would report the command's end. Its command joins instead, first
    // of all.
    if let Some(procs) = context.cgroup_procs_fd
        && !context.joins()
    {
        join_cgroup(procs)?;
    }

    // New namespaces, owned by the new user namespace, over which this
    // process holds full capabilities: the sandbox setup below is
    // unprivileged operations against namespaces this process owns. With a
    // PID namespace requested, this process stays outside it; the child
    // process forked next is its PID 1. A restriction creates no namespaces
    // at all — that is its defining degradation. Nor does a launch that joins a
    // running sandbox: it joins that sandbox's below, once the descriptors it
    // keeps are the only ones left.
    if matches!(plan.confinement, crate::mechanism::Confinement::Container) && !context.joins() {
        // SAFETY: `unshare_unsafe` is unsafe only because UnshareFlags::FILES
        // can invalidate file descriptors observed by other threads; the flags
        // frozen at build time never include the descriptor table, and this
        // process is a freshly forked single-threaded child process besides.
        unsafe { thread::unshare_unsafe(plan.unshare) }
            .map_err(|errno| (SetupStep::Unshare, errno, 0))?;
    }

    // Sweep the descriptor table down to the launch channels. The sandbox
    // stages are forked from the post-sweep table, so the command starts
    // with exactly its standard streams — no caller descriptor leaks into
    // the sandbox, and no caller resource is pinned by the supervisor for
    // the sandbox's lifetime. A caller's own `Stdio::Fd` descriptor is kept
    // here, because the command stage still has to copy it onto a standard
    // stream; `wire_stdio` marks it close-on-exec once it has, so it is gone
    // by the time the command image starts.
    sweep_fds(context).map_err(|errno| (SetupStep::SweepFds, errno, 0))?;

    // Where this stage supervises from outside the sandbox's PID namespace, it
    // is the delegate for the command's nested identity map, and the host's
    // `/proc` is the procfs that indexes it: the pid the fork below returns
    // names the command there, in the PID namespace this stage is in. Opened
    // now rather than after the fork, because the command's `pivot_root` acts
    // on the mount namespace this stage shares with it and would change what
    // the path resolves to, and before a join, which changes it the same way.
    let procfs = if context.supervised_outside() && delegates_nested_map(context) {
        Some(open_procfs(HOST_PROCFS).map_err(|errno| (SetupStep::OpenSandboxProcfs, errno, 0))?)
    } else {
        None
    };

    // A joining command that moves into a cgroup of its own enters the
    // sandbox's cgroup namespace itself, once it has moved; see
    // `CGROUP_NAMESPACE_AFTER_MOVE`.
    let deferred = if context.cgroup_procs_fd.is_some() {
        CGROUP_NAMESPACE_AFTER_MOVE
    } else {
        thread::UnshareFlags::empty()
    };
    let mut entry = match context.join {
        Some(target) => Some(
            join_sandbox(target, plan.unshare, deferred)
                .map_err(|errno| (SetupStep::JoinSandbox, errno, 0))?,
        ),
        None => None,
    };

    // The session keyring, the one piece of the caller's session the sweep
    // cannot reach because it is a credential rather than a descriptor. Every
    // sandbox stage is forked from this process, so replacing it here replaces
    // it for all of them, in a restriction as in a container, and so does the
    // filter installed where it cannot be replaced.
    replace_session_keyring(plan).map_err(|errno| (SetupStep::ReplaceSessionKeyring, errno, 0))?;

    // Establish the identity map, after the sweep so the map gate survives
    // it, and before any further fork so every sandbox stage runs in a
    // fully mapped namespace. This stage is the process that unshared, so
    // its /proc/self map files name the new namespace. A joining launch
    // entered a namespace whose map is in force already.
    if matches!(plan.confinement, crate::mechanism::Confinement::Container) && !context.joins() {
        establish_identity_map(context)?;
    }

    // The gate the map is established across, created immediately before the
    // fork so that this stage and the command are its only holders.
    let seam = nested_seam(procfs)?;

    // Where the init takes a process group of its own, it forks the command
    // only once this stage is gone, and watches for that through a pidfd of
    // this stage that it inherits; see `await_launch_stage`. A joining launch
    // has no init, and its command takes the group itself.
    let launch_stage = if context.own_process_group() && !context.joins() {
        Some(
            process::pidfd_open(process::getpid(), PidfdFlags::empty())
                .map_err(|errno| (SetupStep::AwaitLaunchStage, errno, 0))?,
        )
    } else {
        None
    };

    let fork_step = if context.supervised_outside() {
        SetupStep::ForkCommand
    } else {
        SetupStep::ForkInit
    };
    // SAFETY: the child process continues with frozen data and raw syscalls
    // only, per this module's constraints, and never returns.
    match unsafe { sys::fork() }.map_err(|errno| (fork_step, errno, 0))? {
        sys::Fork::Child => {
            if !context.supervised_outside() {
                // The init unblocks its own signals, once it has left the
                // caller's process group; see `take_process_group`.
                stage_init(context, launch_stage)
            } else {
                // A joining command enters the sandbox's cgroup before anything
                // else, then the cgroup namespace the launch stage left it, and
                // leaves the caller's process group as the init does for a
                // first command, for the same reason, with every signal still
                // blocked as the fork left it. The command keeps them blocked
                // until its exec is near; see `withhold_image`.
                if context.joins() {
                    if let Some(procs) = context.cgroup_procs_fd {
                        join_cgroup(procs)?;
                    }
                    if let Some(mut entry) = entry.take() {
                        entry
                            .enter(deferred)
                            .map_err(|errno| (SetupStep::JoinSandbox, errno, 0))?;
                    }
                    take_process_group(context)?;
                }
                // The command keeps its own end of the gate and drops the
                // delegate's side of the seam, which is not its to hold.
                let gate = seam.map(|seam| {
                    drop(seam.procfs);
                    drop(seam.delegate);
                    seam.command
                });
                stage_command(context, gate)
            }
        }
        sys::Fork::ParentOf(child) => {
            // The command enters what is left of the sandbox through its own
            // copy of the entry.
            drop(entry);
            // The terminal channel is for the stage just forked, which allocates
            // the terminal and sends the primary, and the listener channel for
            // the command stage below it; this process sends over neither.
            for channel in [context.terminal_channel_fd, context.listener_channel_fd]
                .into_iter()
                .flatten()
            {
                // SAFETY: the raw descriptor is this process's own copy of the
                // channel's sandbox end, closed exactly once here and never used
                // again in this process.
                unsafe { rustix::io::close(channel.as_raw_fd()) };
            }
            drop(launch_stage);
            let pidfd = match publish_supervised(context, child) {
                Ok(pidfd) => pidfd,
                Err(errno) => {
                    // The caller never received the supervisor, so the
                    // just-forked process must not outlive this failure:
                    // kill and collect it before reporting, so it cannot
                    // run unsupervised or write a report record of its own.
                    abandon_command(child);
                    return Err((SetupStep::SendPidfd, errno, 0));
                }
            };
            // The nested map, established while the report pipe is still open
            // and a failure is still reportable. The seam drops with it, so
            // neither the procfs nor the gate outlives the step that needed
            // them.
            if let Some(seam) = seam {
                let NestedSeam {
                    procfs,
                    delegate,
                    command,
                } = seam;
                drop(command);
                if let Err(failure) =
                    delegate_nested_map(context, procfs.as_fd(), delegate.as_fd(), child)
                {
                    abandon_command(child);
                    return Err(failure);
                }
            }
            if !context.supervised_outside() {
                // The init supervises itself from inside the namespace;
                // this stage's work is done.
                sys::exit_group(0)
            }
            if !context.holds_sandbox()
                && let Err(errno) = withhold_stage()
            {
                abandon_command(child);
                return Err((SetupStep::SetNotDumpable, errno, 0));
            }
            let children = match watch_children() {
                Ok(children) => children,
                Err(errno) => {
                    abandon_command(child);
                    return Err((SetupStep::WatchCommand, errno, 0));
                }
            };
            supervisor_hygiene(context, Role::Outside);
            supervise(
                context,
                Some(pidfd.as_fd()),
                children.as_fd(),
                Some(child),
                Role::Outside,
            )
        }
    }
}

/// Opens the supervised process's pidfd and sends it, with the host pid as
/// payload, to the caller over the control socket.
fn publish_supervised(context: &Context<'_>, child: Pid) -> Result<OwnedFd, Errno> {
    let pidfd = process::pidfd_open(child, PidfdFlags::empty())?;
    let payload = child.as_raw_nonzero().get().to_le_bytes();
    frame::send_with_fd(context.control_fd, &payload, pidfd.as_fd())?;
    Ok(pidfd)
}
