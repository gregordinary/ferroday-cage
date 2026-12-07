//! The post-fork stages: namespaces, sandbox setup, the command exec, and
//! the supervisor.
//!
//! A launch runs across a small tree of forked processes. Stage A is forked
//! from the caller and is short-lived: it scrubs the inherited signal state,
//! holds each standard stream number the caller left closed, unshares the
//! namespaces, sweeps the inherited descriptor table, replaces the inherited
//! session keyring or, where it cannot, refuses the key syscalls to everything
//! it forks, forks the next stage, and publishes that stage's pidfd back to the
//! caller over the control socket.
//!
//! With a PID namespace (the default), the process A forks is the sandbox
//! init — PID 1 inside the namespace. It leaves the caller's session or
//! process group, performs the sandbox setup (identity maps, hostname,
//! loopback, the mount profile over a fresh procfs, the pivot), forks the
//! command as PID 2 once stage A is gone, and then supervises: collecting
//! orphaned descendants, forwarding termination requests, watching the
//! control socket for caller exit, and reporting the command's wait status
//! over the status pipe before exiting. Its exit tears the namespace down, so
//! processes the command left running are terminated by the kernel.
//!
//! Without a PID namespace there is no init, and the command process is itself
//! the supervisor the caller's handle anchors on. Stage A forks that one
//! process, which performs the sandbox setup and becomes the command, and stays
//! outside as its parent until the outcome arrives.
//!
//! A restriction launch (the fallback for hosts without user namespaces)
//! takes the same outside-supervised shape, with the namespace and mount
//! work removed: stage A creates no namespaces, and the command process
//! changes its working directory, applies the hardening plan, and execs
//! against the host filesystem.
//!
//! A container's command process ends one user namespace deeper than the rest
//! of the sandbox. Between its resource limits and its hardening it enters a
//! nested user namespace, which is what locks the flags of every mount the
//! setup established — see [`enter_nested_namespace`]. Under a range map the
//! nested map is written by whichever process forked the command, over a gate
//! that process creates immediately before the fork; see
//! [`delegate_nested_map`].
//!
//! Everything here executes between [`sys::fork`] and `execve` or
//! `exit_group`. The caller may be multithreaded, so these processes —
//! single-threaded copies — must not:
//!
//! - allocate from the global allocator, whose lock may be held by a caller
//!   thread that does not exist in the copy;
//! - acquire any other lock, for the same reason;
//! - panic, since unwinding formats and allocates;
//! - call into libc or the thread runtime, whose state is stale in the
//!   copy.
//!
//! The launch stage runs inside [`sys::in_child`], and every stage forked from
//! it carries that in the stack the fork copied, so a panic that broke the
//! rule would end the process with `exit_group(127)` rather than unwind into
//! the caller's code.
//!
//! Every operation below is a raw syscall, through rustix or [`sys`], over
//! data frozen by the caller before the fork. The exception is a dropped
//! [`OwnedFd`], which the standard library closes through libc's `close`, an
//! async-signal-safe wrapper of the one syscall; the [`mechanism`](super)
//! documentation states why that is safe here.
//!
//! Mount targets are resolved against the new-root descriptor with `openat2`
//! and `RESOLVE_IN_ROOT`, so an absolute symlink inside the rootfs resolves
//! within the rootfs and cannot reach the host tree during the pre-pivot
//! window. A target beneath an earlier mount of the profile is resolved the
//! same way from that mount's own descriptor, which the setup keeps while a
//! later step needs it, so it lands in that mount whatever renames the
//! directories above it meanwhile; see [`Profile`]. What a step mounts is made
//! detached and attached onto the resolved descriptor with `move_mount`: a
//! filesystem of the sandbox's own through `fsopen` and `fsmount` (see
//! [`fresh_mount`]), a bind as a clone of its source's tree, an overlay through
//! the same calls. A raw mount is the one step `mount(2)` makes, verbatim, and
//! it and the remount that stands in for `mount_setattr` below Linux 5.12
//! address the descriptor through its `/proc/self/fd` path, formatted into a
//! stack buffer; the host `/proc` is still mounted at that point.
//!
//! [`enter_nested_namespace`]: userns::enter_nested_namespace
//! [`delegate_nested_map`]: userns::delegate_nested_map
//! [`Profile`]: profile::Profile
//! [`fresh_mount`]: mount::fresh_mount

mod command;
mod descriptors;
mod join;
mod keyring;
mod mount;
mod profile;
mod session;
mod setup;
mod signals;
mod stack;
mod supervisor;
mod targets;
mod userns;

pub(crate) use descriptors::sweep_fds_keeping;
pub(super) use mount::{attach, attach_over_root, empty_tmpfs, fresh_mount, open_frozen};
pub(super) use profile::MountSlot;
pub(super) use signals::reset_signals;
pub(super) use stack::{StackBuf, fd_path};
pub(super) use userns::{HOST_PROCFS, MapDuty, MapFailure, MapStep, enter_mapped_namespace};

use std::convert::Infallible;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::process::{self, Pid, PidfdFlags, Signal, WaitOptions};
use rustix::thread;

use super::protocol::{report, report_held};
use super::sys::{self, SigSet};
use super::{JoinTarget, LaunchPlan, frame};
use crate::error::SetupStep;
use command::{await_proceed, exec_command, stage_command};
use descriptors::{hold_closed_streams, sweep_fds};
use join::{CGROUP_NAMESPACE_AFTER_MOVE, join_cgroup, join_sandbox};
use keyring::replace_session_keyring;
use session::{await_launch_stage, open_terminal, start_own_session, take_process_group};
use setup::setup_sandbox;
use signals::{SUPERVISOR_MASK, replace_mask, watch_children, withhold_stage};
use supervisor::{Role, supervise, supervisor_hygiene};
use userns::{
    NestedSeam, delegate_nested_map, delegates_nested_map, establish_identity_map, nested_seam,
    open_procfs,
};

/// Everything the stages touch: the frozen plan plus the pointer arrays,
/// identity-map lines, and channel descriptors assembled by the caller
/// immediately before the fork.
pub(super) struct Context<'a> {
    pub(super) plan: &'a LaunchPlan,
    /// NUL-terminated `argv` pointer array over `plan.program` and
    /// `plan.args`.
    pub(super) argv: &'a [*const u8],
    /// NUL-terminated `envp` pointer array over `plan.env`.
    pub(super) envp: &'a [*const u8],
    /// The single-identity uid map line, `0 <euid> 1`; empty for a range
    /// map, which is written by the caller's delegate instead.
    pub(super) uid_line: &'a [u8],
    /// The single-identity gid map line, `0 <egid> 1`; empty for a range
    /// map.
    pub(super) gid_line: &'a [u8],
    /// Write end of the report pipe.
    pub(super) report_fd: BorrowedFd<'a>,
    /// Write end of the status pipe.
    pub(super) status_fd: BorrowedFd<'a>,
    /// Sandbox end of the control socket.
    pub(super) control_fd: BorrowedFd<'a>,
    /// The shared `/dev/null` descriptor: the null stdin disposition, the
    /// placeholders [`hold_closed_streams`] holds closed standard numbers
    /// with, and the supervisor's own stdio.
    pub(super) null_fd: BorrowedFd<'a>,
    /// Write end of the captured standard output, when observing.
    pub(super) capture_stdout_fd: Option<BorrowedFd<'a>>,
    /// Write end of the captured standard error, when observing.
    pub(super) capture_stderr_fd: Option<BorrowedFd<'a>>,
    /// Read end of the proceed pipe, when the launch is gated: the command
    /// stage blocks on it before `execve` until the caller releases it, the
    /// window in which a userspace network stack is attached.
    pub(super) proceed_fd: Option<BorrowedFd<'a>>,
    /// Stage A's end of the map gate, when a delegate writes the map: stage
    /// A signals ready on it after unsharing and blocks until the caller's
    /// delegate has established the identity map.
    pub(super) map_gate_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard input, when the plan names one: kept
    /// through the descriptor sweep and duplicated onto the command's file
    /// descriptor 0 alongside the capture pipes.
    pub(super) stdin_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard output, when the plan names one, on the
    /// same terms as [`stdin_fd`](Self::stdin_fd).
    pub(super) stdout_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard error, when the plan names one.
    pub(super) stderr_fd: Option<BorrowedFd<'a>>,
    /// The pseudoterminal to allocate, when this is a terminal launch: the first
    /// process of the sandbox proper allocates it once the root is in place,
    /// makes it the session's controlling terminal, and the command wires its
    /// replica onto all three standard streams.
    pub(super) terminal: Option<&'a crate::terminal::Terminal>,
    /// The sandbox end of the terminal channel, when this is a terminal launch:
    /// the primary of the pseudoterminal goes back to the caller over it.
    pub(super) terminal_channel_fd: Option<BorrowedFd<'a>>,
    /// The sandbox end of the listener channel, where a seccomp filter's
    /// refusals are reported: the command stage sends the filter's listener
    /// back over it. Every other process of the launch closes its copy, so the
    /// caller reads end-of-file where the command stage fails first.
    pub(super) listener_channel_fd: Option<BorrowedFd<'a>>,
    /// Whether the init makes its process group the foreground of the caller's
    /// terminal, standard input: the caller decided at the launch that it
    /// lends the terminal, as [`Foreground`](super::Foreground) describes.
    pub(super) take_foreground: bool,
    /// One slot per op of the mount profile, allocated by the caller, where the
    /// setup keeps the descriptor of what an op mounted while a later step
    /// resolves a path beneath it, and a hidden directory's tmpfs until the
    /// profile is in place and the tmpfs is made read-only. The caller's copy
    /// stays empty.
    pub(super) mounts: &'a [MountSlot],
    /// The `cgroup.procs` of the sandbox's leaf cgroup, when the launch has a
    /// cgroup: the launch stage writes itself into it before anything else.
    pub(super) cgroup_procs_fd: Option<BorrowedFd<'a>>,
    /// The process that holds a running sandbox's namespaces, when this
    /// launch is a further command joining that sandbox rather than a sandbox
    /// of its own: its init, or without a PID namespace the launch stage that
    /// supervises its first command from outside. The launch stage joins those
    /// namespaces in place of creating its own; see [`join_sandbox`].
    pub(super) join: Option<JoinTarget<'a>>,
}

impl Context<'_> {
    /// Whether the process that forks the command gives it a process group of
    /// its own in the caller's session: the init, or for a joining launch the
    /// command itself; see [`LaunchPlan::own_process_group`].
    fn own_process_group(&self) -> bool {
        self.plan.own_process_group(self.terminal.is_some())
    }

    /// Whether this launch joins a running sandbox; see
    /// [`join`](Self::join).
    fn joins(&self) -> bool {
        self.join.is_some()
    }

    /// Whether the launch stage supervises the command from outside the
    /// sandbox's PID namespace: where the sandbox has none, and wherever the
    /// launch joins a running sandbox, whose init is the first command's.
    fn supervised_outside(&self) -> bool {
        self.joins() || !self.plan.pid_namespace
    }

    /// Whether the launch stage holds the namespaces a further command joins:
    /// the stage of a container's first command without a PID namespace; see
    /// [`withhold_stage`].
    fn holds_sandbox(&self) -> bool {
        matches!(self.plan.confinement, super::Confinement::Container)
            && !self.joins()
            && !self.plan.pid_namespace
    }
}

/// A failed setup step: the step, the errno, and the 1-based index of the
/// subject it was operating on within its own list — the mount op, the resource
/// limit, the Landlock rule — or zero when the step has no subject.
type Failure = (SetupStep, Errno, u32);

/// Stage A: the launch stage, forked directly from the caller.
///
/// Never returns: control ends in `execve` (via a later stage on this
/// process's path), `exit_group`, or the supervisor loop's exit.
pub(super) fn stage_a(context: &Context<'_>) -> ! {
    match run_stage_a(context) {
        Ok(never) => match never {},
        Err((step, errno, detail)) => {
            report(context.report_fd, step, errno, detail);
            sys::exit_group(127)
        }
    }
}

/// The launch stage proper. Returns only on failure, naming the step.
fn run_stage_a(context: &Context<'_>) -> Result<Infallible, Failure> {
    let plan = context.plan;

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
    reset_signals(&SigSet::all()).map_err(|errno| (SetupStep::ResetSignals, errno, 0))?;

    // Every standard number the caller left closed, held before anything here
    // creates a descriptor that would land on it. Nothing above created one,
    // and the fork's pidfd is the caller's alone.
    hold_closed_streams(context.null_fd).map_err(|errno| (SetupStep::SweepFds, errno, 0))?;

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
    if matches!(plan.confinement, super::Confinement::Container) && !context.joins() {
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
    if matches!(plan.confinement, super::Confinement::Container) && !context.joins() {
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

/// Stage init: PID 1 of the new PID namespace. Leaves the caller's session or
/// process group, sets the sandbox up, forks the command as PID 2 once the
/// launch stage is gone, and supervises it from inside.
///
/// `launch_stage` is a pidfd of the launch stage, present where the init takes
/// a process group of its own; see [`await_launch_stage`].
///
/// Entered with every signal blocked, as the fork left it. The mask is
/// replaced only once [`take_process_group`] is behind it, and with the
/// supervisor's own mask rather than an empty one: `SIGCHLD` stays blocked for
/// the descriptor [`supervise`] reads it from.
fn stage_init(context: &Context<'_>, launch_stage: Option<OwnedFd>) -> ! {
    let detached = start_own_session(context)
        .and_then(|()| take_process_group(context))
        .and_then(|()| {
            replace_mask(&SUPERVISOR_MASK).map_err(|errno| (SetupStep::ResetSignals, errno, 0))
        });
    if let Err((step, errno, detail)) = detached {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }
    let procfs = match setup_sandbox(context) {
        Ok(procfs) => procfs,
        Err((step, errno, detail)) => {
            report(context.report_fd, step, errno, detail);
            sys::exit_group(127)
        }
    };
    let replica = match open_terminal(context) {
        Ok(replica) => replica,
        Err((step, errno, detail)) => {
            report(context.report_fd, step, errno, detail);
            sys::exit_group(127)
        }
    };
    // The gate the command's nested identity map is established across, created
    // immediately before the fork so that this process and the command are its
    // only holders.
    let seam = match nested_seam(procfs) {
        Ok(seam) => seam,
        Err((step, errno, detail)) => {
            report(context.report_fd, step, errno, detail);
            sys::exit_group(127)
        }
    };
    if let Err((step, errno, detail)) = await_launch_stage(launch_stage) {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }
    if !context.plan.runs_command {
        drop(seam);
        drop(replica);
        hold_sandbox(context)
    }

    // SAFETY: as at every fork here: the child process touches only frozen
    // data and raw syscalls, and never returns.
    match unsafe { sys::fork() } {
        Err(errno) => {
            report(context.report_fd, SetupStep::ForkCommand, errno, 0);
            sys::exit_group(127)
        }
        Ok(sys::Fork::Child) => {
            // The command keeps every signal blocked until its exec is near;
            // see `withhold_image`. It keeps its own end of the gate and drops
            // the delegate's side of the seam, which is not its to hold.
            let gate = seam.map(|seam| {
                drop(seam.procfs);
                drop(seam.delegate);
                seam.command
            });
            exec_command(context, gate, replica)
        }
        Ok(sys::Fork::ParentOf(command)) => {
            // The replica is the command's now. End-of-file on the caller's
            // primary waits for the last replica anywhere to close, so this
            // process drops its copy before it settles in to supervise, which
            // never returns and so never drops anything.
            drop(replica);
            // The listener channel is the command's to send over, and the
            // caller reads end-of-file on it only once this copy is gone too.
            if let Some(channel) = context.listener_channel_fd {
                // SAFETY: the raw descriptor is this process's own copy of the
                // channel's sandbox end, closed exactly once here and never
                // used again in this process.
                unsafe { rustix::io::close(channel.as_raw_fd()) };
            }
            // The descriptors the supervisor sleeps on, the command's pidfd
            // and its children's signals; opened before anything else so a
            // failure is still reportable.
            let watched = process::pidfd_open(command, PidfdFlags::empty())
                .and_then(|pidfd| watch_children().map(|children| (pidfd, children)));
            let (pidfd, children) = match watched {
                Ok(watched) => watched,
                Err(errno) => {
                    report(context.report_fd, SetupStep::WatchCommand, errno, 0);
                    sys::exit_group(127)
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
                    command: command_end,
                } = seam;
                drop(command_end);
                if let Err((step, errno, detail)) =
                    delegate_nested_map(context, procfs.as_fd(), delegate.as_fd(), command)
                {
                    abandon_command(command);
                    report(context.report_fd, step, errno, detail);
                    sys::exit_group(127)
                }
            }
            supervisor_hygiene(context, Role::Init);
            supervise(
                context,
                Some(pidfd.as_fd()),
                children.as_fd(),
                Some(command),
                Role::Init,
            )
        }
    }
}

/// Holds a sandbox started with no command of its own, as its init: in place of
/// forking a command, waits at the gate where the launch is held there, and then
/// supervises the sandbox until it is ended.
///
/// The gate is the one a command waits at before its own confinement, and the
/// init reports itself held at it as a command does, so a caller attaches a
/// network stack to a started sandbox as to any other. The listener channel
/// has no command to send over it, and this process's copy closes, so the
/// caller's end reads end-of-file.
///
/// The supervisor then has nothing of its own to wait for. A further command
/// joins the sandbox from outside, and what it leaves behind is reparented here
/// and collected. The sandbox ends when the caller ends it, and on a
/// termination request once every process of it has ended; see [`supervise`].
fn hold_sandbox(context: &Context<'_>) -> ! {
    if let Some(channel) = context.listener_channel_fd {
        // SAFETY: the raw descriptor is this process's own copy of the
        // channel's sandbox end, closed exactly once here and never used again
        // in this process.
        unsafe { rustix::io::close(channel.as_raw_fd()) };
    }
    if let Some(proceed) = context.proceed_fd {
        report_held(context.report_fd);
        if let Err((step, errno)) = await_proceed(proceed) {
            report(context.report_fd, step, errno, 0);
            sys::exit_group(127)
        }
    }
    let children = match watch_children() {
        Ok(children) => children,
        Err(errno) => {
            report(context.report_fd, SetupStep::WatchCommand, errno, 0);
            sys::exit_group(127)
        }
    };
    supervisor_hygiene(context, Role::Init);
    supervise(context, None, children.as_fd(), None, Role::Init)
}

/// Kills and collects the command after the delegate failed to establish its
/// nested identity map, or after its supervisor could not be published.
///
/// Killed rather than released by closing the gate: the command would see
/// end-of-file and report a failure of its own, and a second failure in a pipe
/// whose protocol ends at the first is a report the caller cannot decode. The
/// command is blocked at the gate, or has not reached it, before it has run
/// anything of the caller's, so nothing is lost by ending it here.
///
/// The caller side's [`abandon_gated_child`](super::abandon_gated_child) does
/// the same for its own children, through the pidfds their forks opened,
/// because the caller may run a reaper of its own. The command needs none: it
/// is this process's unreaped child process until the wait below, and nothing
/// else in this process reaps, so the number names nothing else.
fn abandon_command(command: Pid) {
    let _ = process::kill_process(command, Signal::KILL);
    let _ = frame::retry_on_intr!(process::waitpid(Some(command), WaitOptions::empty()));
}

/// Helpers the unit tests of the post-fork stages' modules share.
#[cfg(test)]
mod fixture {
    use std::os::fd::OwnedFd;

    use rustix::fs::{self, Mode, OFlags};

    /// Opens a directory the way the sandbox stage holds its new root.
    pub(super) fn open_root(path: &std::path::Path) -> OwnedFd {
        fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the scratch directory opens")
    }
}
