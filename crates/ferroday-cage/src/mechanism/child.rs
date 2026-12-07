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

mod descriptors;
mod join;
mod keyring;
mod profile;
mod session;
mod signals;
mod stack;
mod targets;
mod userns;

pub(crate) use descriptors::sweep_fds_keeping;
pub(super) use profile::MountSlot;
pub(super) use signals::reset_signals;
pub(super) use stack::{StackBuf, fd_path};
pub(super) use userns::{HOST_PROCFS, MapDuty, MapFailure, MapStep, enter_mapped_namespace};

use std::convert::Infallible;
use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::event::{PollFd, PollFlags};
use rustix::fs::{self, Mode, OFlags, ResolveFlags, StatVfsMountFlags};
use rustix::io::Errno;
use rustix::mount::{self, MountFlags, MountPropagationFlags, UnmountFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process::{self, Pid, PidfdFlags, Signal, WaitOptions, WaitStatus};
use rustix::thread;
use syscalls::Sysno;

use super::bounds::LINK_BUF;
use super::overlay::{OverlayLayers, mount_overlay};
use super::protocol::{
    CONTROL_END, CONTROL_SIGNAL, CONTROL_TERMINATE, STATUS_DUMPED, STATUS_EXITED, STATUS_SIGNALED,
    encode_status, report, report_held,
};
use super::sys::{self, SigSet};
use super::{
    FreshFs, FsParam, JoinTarget, LaunchPlan, MountAction, OverlayPlan, RootPlan, STDERR_FILENO,
    StdioPlan, frame, resolve, seccomp,
};
use crate::error::SetupStep;
use descriptors::{hold_closed_streams, sweep_fds};
use join::{CGROUP_NAMESPACE_AFTER_MOVE, join_cgroup, join_sandbox};
use keyring::{admit_filter_install, replace_session_keyring};
use profile::{Profile, execute_op, hold_name, is_directory};
use session::{await_launch_stage, open_terminal, start_own_session, take_process_group};
use signals::{
    SUPERVISOR_MASK, drain_signals, ignore_outside_signals, ignore_sigpipe, replace_mask,
    watch_children, withhold_image, withhold_stage,
};
use userns::{
    NestedSeam, delegate_nested_map, delegates_nested_map, ensure_procfs, enter_nested_namespace,
    establish_identity_map, nested_procfs_op, nested_seam, open_procfs,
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

/// Stage command, supervised from outside by the launch stage: setup and exec
/// in one process. In a container without a PID namespace the setup is the
/// full sandbox sequence. In a restriction there is nothing to build, and in a
/// launch that joins a running sandbox everything is built already, so only
/// the working directory changes.
fn stage_command(context: &Context<'_>, nested_gate: Option<OwnedFd>) -> ! {
    let setup = start_own_session(context).and_then(|()| match context.plan.confinement {
        _ if context.joins() => enter_workdir(context),
        // The setup opens no procfs here: without a PID namespace the delegate
        // for the nested map is the launch stage, outside, which holds the
        // host's own.
        super::Confinement::Container => setup_sandbox(context).map(|_| ()),
        #[cfg(feature = "hardening")]
        super::Confinement::Restriction => enter_workdir(context),
    });
    let replica = setup.and_then(|()| open_terminal(context));
    match replica {
        Ok(replica) => exec_command(context, nested_gate, replica),
        Err((step, errno, detail)) => {
            report(context.report_fd, step, errno, detail);
            sys::exit_group(127)
        }
    }
}

/// The setup of a command whose root is in place already: no namespaces to
/// configure and no root to swap, only the working directory to change,
/// before the hardening and the exec. A restriction's root is the host's, and
/// a joining command's is the running sandbox's, which the join made its root.
///
/// The root is the working directory a plan carrying none means, exactly as it
/// is for a cage: `validate_workdir` collapses `/` to no workdir at all, so an
/// absent one and an explicit `/` are the same request. A cage arrives there by
/// the unconditional `chdir` its pivot ends with, and a restriction pivots
/// nothing, so it says so here. Without it the command would inherit the
/// caller's own directory, which is a different command each time it is
/// launched from somewhere else.
fn enter_workdir(context: &Context<'_>) -> Result<(), Failure> {
    let workdir = match &context.plan.workdir {
        Some(workdir) => workdir.as_c_str(),
        None => c"/",
    };
    process::chdir(workdir).map_err(|errno| (SetupStep::ChdirWorkdir, errno, 0))?;
    Ok(())
}

/// Wires the command's standard streams and executes the command.
///
/// `nested_gate` is this process's end of the gate the sandbox's own delegate
/// established the nested identity map across, present only where a delegate
/// writes it; it is closed as the entry returns. `terminal` is the replica of a
/// terminal launch's pseudoterminal, wired onto all three standard streams.
///
/// Never returns: on success `execve` replaces the process image, and on
/// failure the step and errno are reported over the report pipe and the
/// process exits. The exit status of a failed stage is not meaningful to
/// the caller, which trusts the pipe record instead.
fn exec_command(
    context: &Context<'_>,
    nested_gate: Option<OwnedFd>,
    terminal: Option<OwnedFd>,
) -> ! {
    if let Err(errno) = wire_stdio(context, terminal.as_ref().map(AsFd::as_fd)) {
        report(context.report_fd, SetupStep::WireStdio, errno, 0);
        sys::exit_group(127)
    }

    // The launch gate, when the caller requested one: block until the caller
    // releases the command. This is the seam at which a userspace network
    // stack is attached to the sandbox's network namespace — the caller holds
    // the command here, joins the namespace and brings up its tap, then
    // proceeds. The wait is before the hardening layer so a seccomp filter
    // cannot deny the read that releases it. The caller is told the command is
    // here first: every namespace and mount is in place by now, so the
    // process it attaches to is the one the sandbox will run in.
    if let Some(proceed) = context.proceed_fd {
        report_held(context.report_fd);
        if let Err((step, errno)) = await_proceed(proceed) {
            report(context.report_fd, step, errno, 0);
            sys::exit_group(127)
        }
    }

    // The resource limits, applied before the hardening layer, so no seccomp
    // filter is installed yet that could deny the call. A soft limit may move
    // anywhere up to its hard limit, and a hard limit may only come down:
    // raising one needs CAP_SYS_RESOURCE in the initial user namespace, which
    // no sandbox holds. Each limit is inherited across `execve` and by every
    // process the command starts.
    if let Err((step, errno, detail)) = apply_rlimits(context) {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }

    // The nested user namespace, entered before anything below it and after
    // everything above it. Entering one has the kernel copy the mount tree and
    // lock every restriction it carries, which is what makes a read-only bind a
    // boundary rather than a default the command could remount away.
    //
    // The position is forced, not preferred. The kernel re-derives the whole
    // credential for the new namespace: securebits go back to the default with
    // the locked bit among them, the bounding set is refilled, and the
    // inheritable and ambient sets are cleared. Every restriction below is
    // therefore applied to the credential this call produces, and any applied
    // above it would be silently undone. The launch gate stays above so a
    // caller attaches its network stack against the namespaces it already
    // knows, and the resource limits with it: raising a hard limit needs
    // CAP_SYS_RESOURCE in the initial user namespace, which no sandbox holds at
    // any depth.
    if let Err((step, errno, detail)) = enter_nested_namespace(context, nested_gate) {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }

    // Every identity map that needed this process dumpable is written, so it
    // is made not dumpable, and only then are its signals unblocked.
    if let Err((step, errno)) = withhold_image() {
        report(context.report_fd, step, errno, 0);
        sys::exit_group(127)
    }

    // The launch's own filters, each where a boundary the configuration sets
    // leaves a reach open that a filter closes. The network filter, wherever
    // the sandbox has a network namespace of its own or the command is held to
    // Landlock's network rights: it refuses the routes out that the namespace
    // or the rights do not cover. The process filter, wherever the signal
    // scope holds a command sharing the PID namespace of processes outside the
    // sandbox: it refuses changing their limits and scheduling, which the
    // scope does not cover. Neither is opt-in, since without it the boundary
    // is not what the configuration says it is. See `seccomp::NetworkFilter`
    // and `seccomp::PROCESS_FILTER`.
    //
    // Installed here, after the nested user namespace is entered: creating one
    // grants the CAP_SYS_ADMIN that an install without no-new-privileges
    // requires, and nothing has set no-new-privileges yet. The hardening layer
    // and the identity switch set it below, and only where a hardening
    // control, a run-as identity, or a presented identity asks for it. A
    // restriction enters no namespace, and `admit_filter_install` sets the
    // flag it always runs under first. A filter survives every step below,
    // including the identity switch and the exec. Installed before the
    // hardening layer, so a caller's own policy stacks on top of it and, where
    // both answer a syscall with an errno, answers with its own.
    let filters = [
        seccomp::NetworkFilter::of(context.plan)
            .map(|filter| (filter.program(), SetupStep::InstallNetworkFilter)),
        seccomp::installs_process_filter(context.plan)
            .then_some((seccomp::PROCESS_FILTER, SetupStep::InstallProcessFilter)),
    ];
    for (program, step) in filters.into_iter().flatten() {
        if let Err(errno) =
            admit_filter_install(context.plan).and_then(|()| seccomp::install(program))
        {
            report(context.report_fd, step, errno, 0);
            sys::exit_group(127)
        }
    }

    // The opt-in hardening layer and the identity switch, applied last so
    // their restrictions bind the command and its descendants and nothing
    // else. The hardening wraps the switch: securebits, no-new-privileges,
    // and Landlock apply first (their syscalls and grant-path opens need the
    // root-inside credentials), then the switch itself, then the capability
    // drop and the seccomp filter — so the filter never governs the switch,
    // and the drop's bounding-set edit relies on the securebits having
    // preserved CAP_SETPCAP. Without the `hardening` feature only the
    // switch exists.
    #[cfg(feature = "hardening")]
    if let Err((step, errno, detail)) = super::harden::apply_pre_switch(&context.plan.hardening) {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }

    if let Err((step, errno)) = switch_identity(context) {
        report(context.report_fd, step, errno, 0);
        sys::exit_group(127)
    }

    #[cfg(feature = "hardening")]
    if let Err((step, errno, detail)) =
        super::harden::apply_post_switch(&context.plan.hardening, context.listener_channel_fd)
    {
        report(context.report_fd, step, errno, detail);
        sys::exit_group(127)
    }

    // `execve` returns only on failure; on success it replaces the process
    // image and never comes back. With a path-lookup search list the candidates
    // are tried in turn; with no search list (the ordinary case) the single
    // program path is executed directly.
    let errno = if context.plan.program_search.is_empty() {
        // SAFETY: `argv` and `envp` are NUL-terminated pointer arrays whose
        // entries point into CStrings owned by the launch plan and the launch
        // frame, all of which outlive this call.
        unsafe {
            sys::execve(
                &context.plan.program,
                context.argv.as_ptr(),
                context.envp.as_ptr(),
            )
        }
    } else {
        exec_search(context)
    };
    report(context.report_fd, SetupStep::Exec, errno, 0);
    sys::exit_group(127)
}

/// Executes the path-lookup candidates in order, returning the errno to report
/// when none of them replaced the process image.
///
/// This is `execvp`'s discipline. `argv[0]` stays the bare command name while
/// the path argument varies, so the command sees the name it was invoked by. A
/// candidate that is merely absent — `ENOENT`, or one of the idiosyncratic ways
/// a network filesystem says the same thing — moves on to the next. `EACCES`
/// also moves on, but is remembered and outranks a later `ENOENT` in the report:
/// "found it, may not run it" is the more useful diagnosis than "not found".
///
/// Any other errno means a candidate was found and its execution failed on its
/// own terms (`ELOOP`, `ENOEXEC`, `ETXTBSY`), so it is reported at once rather
/// than masked by whatever the remaining candidates return. Unlike a shell, the
/// search does not retry an `ENOEXEC` candidate through an interpreter.
fn exec_search(context: &Context<'_>) -> Errno {
    let mut denied = false;
    let mut last = Errno::NOENT;
    for candidate in &context.plan.program_search {
        // SAFETY: `argv` and `envp` are NUL-terminated pointer arrays whose
        // entries point into CStrings owned by the launch plan and the launch
        // frame, all of which outlive this call; `candidate` is a CString in
        // the plan's own search list.
        last = unsafe { sys::execve(candidate, context.argv.as_ptr(), context.envp.as_ptr()) };
        match last {
            Errno::ACCESS => denied = true,
            // Not here, or a filesystem's roundabout way of saying so.
            Errno::NOENT | Errno::STALE | Errno::NOTDIR | Errno::NODEV | Errno::TIMEDOUT => {}
            // A candidate that exists and could not be run.
            _ => return last,
        }
    }
    if denied { Errno::ACCESS } else { last }
}

/// Applies the plan's frozen resource limits to this process, in order.
///
/// `prlimit64` against pid 0 is one raw syscall over values marshaled at build
/// time, so this respects the no-allocation discipline of the post-fork
/// stages. A failure names the 1-based index of the limit that failed, which
/// the caller resolves to the limit's label.
fn apply_rlimits(context: &Context<'_>) -> Result<(), Failure> {
    for (index, entry) in context.plan.rlimits.iter().enumerate() {
        process::setrlimit(entry.kernel, entry.limit).map_err(|errno| {
            (
                SetupStep::SetRlimit,
                errno,
                u32::try_from(index + 1).unwrap_or(0),
            )
        })?;
    }
    Ok(())
}

/// Redirects the command's standard streams per the plan: `/dev/null` for a
/// null disposition, a caller-supplied descriptor for a descriptor one, and the
/// capture pipes on the output pair when observing.
///
/// A capture pipe wins over the plan's own output disposition because the two
/// never coexist: the launch refuses an observer against a disposition that
/// names a destination of its own, so a plan reaching this point with a capture
/// pipe present carries `Inherit`, which names none.
///
/// `dup2` clears close-on-exec on its target as a side effect, which is what
/// lets the redirected stream survive `execve` while every original copy still
/// closes. A caller-supplied source is the one copy the sweep had to keep, so
/// it is marked close-on-exec here once it has been copied — see the end of the
/// body.
///
/// Every source is moved above the standard-stream numbers first, so no source
/// is ever also a target. Only a caller-supplied
/// [`StdioPlan::Fd`](super::StdioPlan::Fd) can be low. The launch keeps its own
/// channels above them, the null descriptor and the capture pipes among them
/// (see [`above_stdio`](super::above_stdio)), and the terminal replica is
/// opened once [`hold_closed_streams`] holds every standard number the caller
/// left closed, so it cannot land on one either. With three streams to wire, a
/// low source is not merely the `dup2(fd, fd)` no-op that leaves close-on-exec
/// set: wiring one stream would *destroy* the source another had not been
/// copied from yet. With standard input on the caller's descriptor 1 and
/// standard output somewhere else, the `dup2` onto 1 would take standard
/// input's source with it.
///
/// A stream the plan leaves inherited is not touched. Where the caller had
/// closed it, its number holds the launch stage's close-on-exec placeholder,
/// and the exec closes it: the command finds the stream closed, as the caller
/// had it, and no channel of the launch's in its place.
fn wire_stdio(context: &Context<'_>, terminal: Option<BorrowedFd<'_>>) -> Result<(), Errno> {
    /// The descriptor a stream's plan names, or `None` where it names no
    /// destination and the launch leaves the inherited one in place.
    fn wired<'fd>(
        plan: &StdioPlan,
        caller: Option<BorrowedFd<'fd>>,
        null: BorrowedFd<'fd>,
    ) -> Option<BorrowedFd<'fd>> {
        match plan {
            StdioPlan::Inherit => None,
            StdioPlan::Null => Some(null),
            // The caller's descriptor, kept through the sweep and carried here.
            StdioPlan::Fd(_) => caller,
        }
    }
    // A terminal launch wires the replica onto all three: a terminal is one
    // stream, and saying so here is more honest than saying it in the observer
    // contract. Nothing contradicts it — the launch refuses a terminal against
    // any stated disposition, and the terminal entry points take no observer —
    // so this is a substitution rather than a precedence rule.
    let (stdin, stdout, stderr) = match terminal {
        Some(replica) => (Some(replica), Some(replica), Some(replica)),
        None => (
            wired(&context.plan.stdin, context.stdin_fd, context.null_fd),
            context
                .capture_stdout_fd
                .or_else(|| wired(&context.plan.stdout, context.stdout_fd, context.null_fd)),
            context
                .capture_stderr_fd
                .or_else(|| wired(&context.plan.stderr, context.stderr_fd, context.null_fd)),
        ),
    };
    // Move any source that sits on a standard-stream number above them, and wire
    // from the relocation instead. The copies are close-on-exec and are closed
    // as this function returns, which is after every `dup2` has taken what it
    // needs; the wired streams are separate descriptors and keep what they were
    // given.
    let mut moved: [Option<OwnedFd>; 3] = [None, None, None];
    for (slot, source) in moved.iter_mut().zip([stdin, stdout, stderr]) {
        if let Some(source) = source
            && source.as_raw_fd() <= STDERR_FILENO
        {
            *slot = Some(rustix::io::fcntl_dupfd_cloexec(source, STDERR_FILENO + 1)?);
        }
    }
    let stdin = moved[0].as_ref().map(AsFd::as_fd).or(stdin);
    let stdout = moved[1].as_ref().map(AsFd::as_fd).or(stdout);
    let stderr = moved[2].as_ref().map(AsFd::as_fd).or(stderr);

    if let Some(stdin) = stdin {
        rustix::stdio::dup2_stdin(stdin)?;
    }
    if let Some(stdout) = stdout {
        rustix::stdio::dup2_stdout(stdout)?;
    }
    if let Some(stderr) = stderr {
        rustix::stdio::dup2_stderr(stderr)?;
    }

    // The sweep kept the caller's own descriptors so the `dup2`s above had
    // something to copy from, and a caller holds one at whatever number it
    // happened to get — 21, say, well clear of the standard streams the sweep
    // also keeps. Copied onto 0, 1 or 2 and left otherwise alone, the original
    // would survive the exec at that number: the command would start holding a
    // second handle to the caller's file, one it keeps after closing and
    // reopening its standard output, and one neither the crate's "a descriptor
    // table holding only its standard streams" nor `sweep_fds_keeping`'s own
    // contract admits. Marking it close-on-exec closes it, and only it: the
    // `dup2` targets were cleared of the flag by the copy, and descriptor flags
    // are per-descriptor and this process's own since the fork, so the caller's
    // copy is untouched.
    for caller in [context.stdin_fd, context.stdout_fd, context.stderr_fd] {
        if let Some(caller) = caller
            && caller.as_raw_fd() > STDERR_FILENO
        {
            rustix::io::fcntl_setfd(caller, rustix::io::FdFlags::CLOEXEC)?;
        }
    }
    Ok(())
}

/// Switches to the configured run-as identity, immediately before the
/// capability drop and `execve`.
///
/// The order is forced by the kernel: supplementary groups and the gid
/// first, while `CAP_SETGID` is effective, and the uid last, because after
/// it the gid is no longer settable. The groups call sets the run-as
/// identity's supplementary groups wherever the build froze a list. It froze
/// none where the gid map is the caller's own gid alone, the single-identity
/// map's gid map: the kernel and shadow's `newgidmap` both deny `setgroups`
/// when they write that map, and the build rejects a run-as identity that
/// names groups. The command then keeps the process's inherited
/// supplementary group list. That list grants nothing beyond what the caller
/// has on the host: the namespace's single-entry gid map presents every other
/// gid as the overflow gid, which is what bounds group membership there, not a
/// clearing call here.
///
/// All three calls are the thread-scoped raw syscalls: this process is
/// single-threaded, so no cross-thread broadcast is needed and none of
/// libc's setxid machinery is involved.
///
/// # No-new-privileges
///
/// Set here rather than only in the hardening layer, because it is what makes
/// the switch a boundary at all. Dropping to a non-zero uid clears the
/// command's capabilities, but on its own it leaves the privilege-raising path
/// through `execve` open. The provisioners apply a tree's permission bits
/// verbatim, so a Debian or Alpine tree ships set-user-ID binaries owned by
/// in-namespace uid 0 and file capabilities to match. The root carries `nosuid`
/// (see `nosuid_root`), but a caller's bind or raw mount keeps its source's
/// flags, and below Linux 5.12 so does every mount the rootfs bind carried
/// along. Without the flag, the non-root command executes such a binary on one
/// of them and is root inside again.
///
/// It costs one `prctl`, needs no privilege, and is inherited across `execve`
/// and by every descendant. The hardening layer sets it too, before Landlock
/// and the seccomp install, which both require it; setting it twice is
/// idempotent, and doing it here is what covers a build without that feature
/// and a launch that asks for a non-root identity and nothing else.
///
/// A presented identity sets it too, and has no switch to make: the nested map
/// already gave the command that identity. There is no uid 0 inside for it to
/// return to, and the flag keeps a file capability from granting it anything
/// across `execve` either.
fn switch_identity(context: &Context<'_>) -> Result<(), (SetupStep, Errno)> {
    if context.plan.run_as.is_none() && context.plan.present_as.is_none() {
        return Ok(());
    }
    rustix::thread::set_no_new_privs(true).map_err(|errno| (SetupStep::SetNoNewPrivs, errno))?;
    let Some(run_as) = &context.plan.run_as else {
        return Ok(());
    };
    if let Some(groups) = &run_as.groups {
        rustix::thread::set_thread_groups(groups).map_err(|errno| (SetupStep::SetGroups, errno))?;
    }
    rustix::thread::set_thread_res_gid(Some(run_as.gid), Some(run_as.gid), Some(run_as.gid))
        .map_err(|errno| (SetupStep::SetGid, errno))?;
    rustix::thread::set_thread_res_uid(Some(run_as.uid), Some(run_as.uid), Some(run_as.uid))
        .map_err(|errno| (SetupStep::SetUid, errno))?;
    Ok(())
}

/// Blocks at the launch gate until the caller releases the command.
///
/// The caller writes one byte to proceed, or drops the write end to abandon
/// the launch. A byte is the go signal; end-of-file means the caller left
/// without proceeding, which is reported as a gate failure so the command
/// never runs unreleased.
fn await_proceed(fd: BorrowedFd<'_>) -> Result<(), (SetupStep, Errno)> {
    let mut byte = [0u8; 1];
    match frame::retry_on_intr!(rustix::io::read(fd, &mut byte)) {
        Ok(0) => Err((SetupStep::AwaitNetworkStack, Errno::CANCELED)),
        Ok(_) => Ok(()),
        Err(errno) => Err((SetupStep::AwaitNetworkStack, errno)),
    }
}

/// The sandbox setup sequence: the identity-dependent namespace
/// configuration through the root swap. The identity map itself is already
/// established — by stage A, before this stage was forked.
///
/// Returns a descriptor for the sandbox's procfs when this stage is the
/// delegate for the command's nested identity map, and `None` otherwise. It is
/// the descriptor of the procfs the mount profile made, which the setup keeps
/// from the moment it is mounted, so nothing put at the procfs's path later,
/// within the launch or by a process sharing the root, stands in for it. A
/// procfs a raw mount made is opened again by name once it is mounted, as
/// every raw mount the setup needs again is; see [`execute_op`].
fn setup_sandbox(context: &Context<'_>) -> Result<Option<OwnedFd>, Failure> {
    let plan = context.plan;

    // The UTS namespace is always new; the hostname changes only when one
    // was configured.
    if let Some(hostname) = &plan.hostname {
        rustix::system::sethostname(hostname.to_bytes())
            .map_err(|errno| (SetupStep::SetHostname, errno, 0))?;
    }

    // In an isolated network namespace the only interface is loopback,
    // which starts down; bring it up so the sandbox can talk to itself.
    if plan.configure_loopback {
        bring_up_loopback().map_err(|errno| (SetupStep::ConfigureLoopback, errno, 0))?;
    }

    // Make the inherited mount tree recursively private: nothing done below
    // propagates back to the host, and pivot_root refuses shared parents.
    mount::mount_change(
        c"/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| (SetupStep::PrivatizeMounts, errno, 0))?;

    // pivot_root requires the new root to be a mount point. A plain cage binds
    // the rootfs onto itself; an overlay-rooted cage mounts an overlay over the
    // rootfs, whose own directory is the overlay's read-only lower, so writes
    // land in the disposable upper and the base stays pristine. Either way the
    // canonical path frozen at build time is opened here, inside the new
    // namespace, without following a link (see `open_frozen`): a mount refuses
    // sources and targets whose mounts are not attached in the caller's
    // namespace, so a descriptor opened before `unshare` cannot anchor this
    // step. The overlay mounts as root inside the now-established identity
    // map, so its copy-up ownership resolves against that map. An empty root
    // has no path; see `mount_empty_root`.
    //
    // Each root carries `nosuid`; see `nosuid_root`. An overlay and an empty
    // root take it at their own mount, where the flag applies directly and no
    // fallback is needed; a bind inherits its source's flags instead and has
    // the attribute added once there is a descriptor for the mount to add it
    // to, before the profile's own mounts, so the recursion covers the root
    // bind and whatever it carried along and nothing the caller went on to
    // mount: a caller's bind keeps its source's flags.
    //
    // The root is mounted detached and attached onto the descriptor of the
    // path, and the descriptor of the mount itself anchors both the
    // mount-target resolution below and the pivot, so no path names the root
    // again.
    let newroot = match &plan.root {
        RootPlan::Bind(rootfs) => {
            let failed = |errno| (SetupStep::BindRootfs, errno, 0);
            let rootfs = open_frozen(rootfs, OFlags::DIRECTORY).map_err(failed)?;
            let newroot = clone_tree(rootfs.as_fd()).map_err(failed)?;
            attach(newroot.as_fd(), rootfs.as_fd()).map_err(failed)?;
            nosuid_root(newroot.as_fd()).map_err(|errno| (SetupStep::NosuidRootfs, errno, 0))?;
            newroot
        }
        RootPlan::Overlay { base, overlay } => {
            let failed = |errno| (SetupStep::MountOverlayRoot, errno, 0);
            let base = open_frozen(base, OFlags::DIRECTORY).map_err(failed)?;
            let layers = OverlayLayers {
                base: base.as_fd(),
                stacked: overlay.lower.get(1..).unwrap_or_default(),
                upper: &overlay.upper,
                work: &overlay.work,
            };
            let newroot = mount_overlay(&layers).map_err(failed)?;
            attach(newroot.as_fd(), base.as_fd()).map_err(failed)?;
            newroot
        }
        RootPlan::Empty => {
            mount_empty_root().map_err(|errno| (SetupStep::MountEmptyRoot, errno, 0))?
        }
        RootPlan::HostReadOnly => {
            mount_host_root().map_err(|errno| (SetupStep::MountHostRoot, errno, 0))?
        }
        // A sandbox's plan always names a root to pivot into, and a
        // restriction's never reaches this stage.
        RootPlan::Host => return Err((SetupStep::EnterRootfs, Errno::INVAL, 0)),
    };

    // The mount profile: host bind sources are still resolvable (the host
    // tree is mounted until the pivot), and every target resolves inside
    // the new root, from the mount it lies beneath (see `Profile`). What an op
    // mounted is kept, in the slot the caller allocated for it, while a later
    // step still resolves beneath it, and a hidden directory's tmpfs until
    // nothing more is made in it.
    let procfs_op = nested_procfs_op(context);
    let profile = Profile {
        root: newroot.as_fd(),
        ops: &plan.ops,
        slots: context.mounts,
        procfs: procfs_op,
    };
    for index in 0..plan.ops.len() {
        execute_op(&profile, index, context.report_fd)
            .map_err(|(step, errno)| (step, errno, index as u32 + 1))?;
    }

    // The procfs the command's nested identity map will be written through,
    // taken only where this stage is the delegate for it. The mount profile
    // has just established it, and the build refused a profile that establishes
    // none for a configuration that reaches here.
    let procfs = match procfs_op {
        Some(op) => {
            let procfs = context
                .mounts
                .get(op)
                .and_then(|slot| slot.mount.take())
                .ok_or((SetupStep::OpenSandboxProcfs, Errno::BADF, 0))?;
            ensure_procfs(procfs.as_fd())
                .map_err(|errno| (SetupStep::OpenSandboxProcfs, errno, 0))?;
            Some(procfs)
        }
        None => None,
    };

    // Last of all, once nothing more is made in them: every hidden
    // directory, and an empty root.
    for (index, op) in plan.ops.iter().enumerate() {
        let Some(slot) = context.mounts.get(index) else {
            continue;
        };
        if let (MountAction::Hide { .. }, Some(hidden)) = (&op.action, slot.mount.take()) {
            let made = is_directory(hidden.as_fd())
                .and_then(|directory| match directory {
                    true => read_only_mount(hidden.as_fd()),
                    false => Ok(()),
                })
                .map_err(|errno| (SetupStep::HidePath, errno, index as u32 + 1));
            slot.mount.set(Some(hidden));
            made?;
        }
    }
    if matches!(plan.root, RootPlan::Empty) {
        read_only_mount(newroot.as_fd())
            .map_err(|errno| (SetupStep::ReadOnlyEmptyRoot, errno, 0))?;
    }

    // Then the name of every path made read-only, now that each mount a hold
    // clones carries the flags it ends with.
    for (index, op) in plan.ops.iter().enumerate() {
        if let MountAction::ReadOnly { parent, .. } = &op.action {
            hold_name(&profile, index, parent)
                .map_err(|(step, errno)| (step, errno, index as u32 + 1))?;
        }
    }

    // Nothing past the profile resolves beneath a mount it kept.
    for slot in context.mounts {
        drop(slot.mount.take());
    }

    process::fchdir(&newroot).map_err(|errno| (SetupStep::EnterRootfs, errno, 0))?;

    // The pivot-into-self idiom: with new_root and put_old both `.`, the old
    // root is stacked on the same mount point, where it can be lazily
    // detached — no put_old directory is imposed on the rootfs.
    process::pivot_root(c".", c".").map_err(|errno| (SetupStep::PivotRoot, errno, 0))?;
    mount::unmount(c".", UnmountFlags::DETACH)
        .map_err(|errno| (SetupStep::DetachOldRoot, errno, 0))?;
    process::chdir(c"/").map_err(|errno| (SetupStep::ChdirNewRoot, errno, 0))?;

    // The working directory, resolved inside the sandbox after the pivot.
    if let Some(workdir) = &plan.workdir {
        process::chdir(workdir.as_c_str()).map_err(|errno| (SetupStep::ChdirWorkdir, errno, 0))?;
    }

    Ok(procfs)
}

/// Who the supervisor is relative to the sandbox.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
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
fn supervisor_hygiene(context: &Context<'_>, role: Role) {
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
        for index in 0..caller.len() {
            let fd = caller[index];
            if fd > STDERR_FILENO && !caller[..index].contains(&fd) {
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
/// request (SIGTERM to the command), a signal to deliver to the command, a
/// request to end the sandbox, or a hangup — the caller exited or dropped the
/// last handle — which ends the sandbox the same way when `stop_with_caller`
/// is set and is otherwise ignored; see [`end_sandbox`]. When the supervised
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
/// collection. Outside, the tracer is a host process the launch does not
/// govern, so the supervisor sleeps until the tracer lets go on its own.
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
fn supervise(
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
        let mut live = 1;
        if let (true, Some(exit)) = (watch_exit, &exit) {
            watched[live] = Watch::Exit;
            fds[live] = PollFd::new(exit, PollFlags::IN);
            live += 1;
        }
        if watch_control {
            watched[live] = Watch::Control;
            fds[live] = PollFd::new(&context.control_fd, PollFlags::IN);
            live += 1;
        }
        // Terminating with no command of its own, the sandbox's other processes
        // are no children of this one, so nothing wakes it as they end: it
        // looks again at an interval instead.
        let timeout = terminating.then(|| crate::poll::timeout(ALONE_INTERVAL));
        match rustix::event::poll(&mut fds[..live], timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            // An unpollable descriptor set has no recovery; exit visibly.
            // As init the exit also tears the namespace down.
            Err(_) => sys::exit_group(127),
        }
        let ready = |watch: Watch| {
            watched[..live]
                .iter()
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
                        // to every process of the sandbox.
                        None => {
                            terminating = true;
                            let _ = sys::kill_all(Signal::TERM);
                        }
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
                                None => sys::kill_all(signal),
                            };
                        }
                    }
                    (CONTROL_END, _) => end_sandbox(role, child),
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
        if child.is_some() && !watch_exit && !released && role == Role::Init {
            let _ = sys::kill_all(Signal::KILL);
            released = true;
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
/// [`STATUS_RECORD_LEN`](super::STATUS_RECORD_LEN) lays it out.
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

/// Mounts the filesystem instance `fs` describes onto the directory `target`
/// names, reporting a failure of the mount as `step`, and returns the mount.
fn mount_fresh(
    target: BorrowedFd<'_>,
    fs: &FreshFs,
    step: SetupStep,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let mount = fresh_mount(fs).map_err(|errno| (step, errno))?;
    attach(mount.as_fd(), target).map_err(|errno| (step, errno))?;
    Ok(mount)
}

/// Makes the tree at `target` read-only where it stands: a clone of it, every
/// mount beneath it included, read-only, bound onto it. Returns the clone.
fn read_only_in_place(target: BorrowedFd<'_>) -> Result<OwnedFd, (SetupStep, Errno)> {
    let tree = clone_tree(target).map_err(|errno| (SetupStep::ReadOnlyPath, errno))?;
    attach_tree(tree, target, true, SetupStep::ReadOnlyPath)
}

/// Clones the tree `at` names, every mount beneath it included, detached.
fn clone_tree(at: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    mount::open_tree(
        at,
        c"",
        mount::OpenTreeFlags::OPEN_TREE_CLONE
            | mount::OpenTreeFlags::OPEN_TREE_CLOEXEC
            | mount::OpenTreeFlags::AT_RECURSIVE
            | mount::OpenTreeFlags::AT_EMPTY_PATH,
    )
}

/// Opens a host path the build froze canonical, for a mount to act on the
/// descriptor, refusing a symbolic link at any component of it.
///
/// The build resolves the rootfs, the overlay's base and every bind source to
/// its canonical path, which holds no link, and a launch reaches the path again
/// only here. A link met there was put in place since, by whatever can write a
/// directory the path runs through: a sandbox an earlier launch of the same
/// plan bound such a directory into writable, for one. Followed, it would mount
/// whatever it names, `~/.ssh` as readily as the tree the plan named. The
/// kernel refuses it instead, with `ELOOP`, and the launch fails at the mount
/// the path was for. The mount then acts on the descriptor, so nothing
/// resolves the path a second time.
pub(super) fn open_frozen(path: &CStr, oflags: OFlags) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        fs::CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC | oflags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
}

/// Attaches the detached mount `mount` names onto the mount target `target`
/// names.
pub(super) fn attach(mount: BorrowedFd<'_>, target: BorrowedFd<'_>) -> Result<(), Errno> {
    mount::move_mount(
        mount,
        c"",
        target,
        c"",
        mount::MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH
            | mount::MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

/// Whether the entry `leaf` names in `dir` is a symbolic link to `content`.
///
/// Read into a buffer on the stack, since this runs after the fork. The build
/// refused a `content` that does not fit it, so a target that fills it is a
/// longer one, truncated, and not `content`.
fn links_to(dir: BorrowedFd<'_>, leaf: &CStr, content: &CStr) -> bool {
    let mut target = [0u8; LINK_BUF];
    match fs::readlinkat_raw(dir, leaf, &mut target[..]) {
        Ok(len) => len < target.len() && &target[..len] == content.to_bytes(),
        Err(_) => false,
    }
}

/// Binds the host tree at `source`, with every mount beneath it, onto the
/// mount target `target` names, read-only throughout when `read_only` asks.
///
/// The source is opened without following a link; see [`open_frozen`]. The
/// tree is cloned detached from that descriptor (`open_tree` with
/// `OPEN_TREE_CLONE`), made read-only while detached, and only then attached
/// (`move_mount`) onto the descriptor the target was resolved to. Nothing
/// between the bind and its restriction resolves a path again. Remounting by
/// path after an ordinary
/// bind would: a sandbox sharing a writable root could rename and symlink in
/// that window, and land the read-only flag on a mount of its choosing while
/// this bind stayed writable. Restricted before it is attached, the bind is
/// never anything but read-only where a path can reach it.
///
/// `mount_setattr` with `AT_RECURSIVE` marks the whole tree in one call and
/// needs no locked-flag handling, because it only adds a restriction, so a
/// read-only bind of a tree that carries its own submounts leaves them
/// read-only too. A kernel without it (before 5.12) has the restriction made
/// after the attach instead, as a remount of the mount the tree's descriptor
/// names, which by then is the bind. No path is resolved again, but the bind
/// is writable for that moment, and only the bind itself is covered: its
/// submounts keep their own flags.
fn bind(
    source: &CStr,
    target: BorrowedFd<'_>,
    read_only: bool,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let failed = |errno| (SetupStep::BindMount, errno);
    let source = open_frozen(source, OFlags::empty()).map_err(failed)?;
    let tree = clone_tree(source.as_fd()).map_err(failed)?;
    attach_tree(tree, target, read_only, SetupStep::BindMount)
}

/// Mounts the overlay `overlay` onto the mount target `target` names, its
/// layers opened as the overlay root's are, without following a link, and
/// through [`mount_overlay`] as that root is mounted, `nosuid` included.
/// Returns the overlay's mount.
fn mount_overlay_at(
    overlay: &OverlayPlan,
    target: BorrowedFd<'_>,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let failed = |errno| (SetupStep::MountOverlay, errno);
    let (base, stacked) = overlay
        .lower
        .split_first()
        .ok_or((SetupStep::MountOverlay, Errno::INVAL))?;
    let base = open_frozen(base, OFlags::DIRECTORY).map_err(failed)?;
    let layers = OverlayLayers {
        base: base.as_fd(),
        stacked,
        upper: &overlay.upper,
        work: &overlay.work,
    };
    let mount = mount_overlay(&layers).map_err(failed)?;
    attach_tree(mount, target, false, SetupStep::MountOverlay)
}

/// Attaches a detached clone, `tree`, onto the mount target `target` names,
/// read-only throughout when `read_only` asks, with the restriction made
/// before the attach as [`bind`] sets out, and returns it, attached. A failure
/// of the attach is reported as `step`, the operation the clone serves.
fn attach_tree(
    tree: OwnedFd,
    target: BorrowedFd<'_>,
    read_only: bool,
    step: SetupStep,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let remount_after = read_only
        && match mount_setattr(tree.as_fd(), MOUNT_ATTR_RDONLY, true) {
            Ok(()) => false,
            Err(Errno::NOSYS) => true,
            Err(errno) => return Err((SetupStep::RemountReadOnly, errno)),
        };
    attach(tree.as_fd(), target).map_err(|errno| (step, errno))?;
    if remount_after {
        remount_top(tree.as_fd(), MountFlags::RDONLY)
            .map_err(|errno| (SetupStep::RemountReadOnly, errno))?;
    }
    Ok(tree)
}

/// Marks the sandbox's root mount, and every mount the rootfs bind carried
/// with it, `nosuid`.
///
/// The root is bound from a host tree and inherits that mount's flags, and the
/// provisioners apply a tree's permission bits verbatim, so a Debian or Alpine
/// rootfs inside the sandbox ships set-user-ID binaries owned by in-namespace
/// uid 0 and file capabilities to match. Without the flag a non-root
/// [`run_as`](crate::CageBuilder::run_as) command executes one of them and is
/// root inside again — and the flag is only worth setting because the nested
/// user namespace locks it, where before the command could have cleared it as
/// readily as it cleared a read-only bind.
///
/// Scoped to the root. A caller's own bind keeps inheriting its source's flags:
/// a caller who binds a host tree in order to run what is in it is entitled to
/// a different answer than the rootfs gets.
///
/// Below Linux 5.12 there is no `mount_setattr`, and the fallback remounts the
/// root mount alone: a mount the rootfs bind carried along beneath it keeps its
/// source's flags there. No-new-privileges, which every non-root command runs
/// with, is what still disarms a set-user-ID binary on one; see
/// `switch_identity`.
fn nosuid_root(root: BorrowedFd<'_>) -> Result<(), Errno> {
    match mount_setattr(root, MOUNT_ATTR_NOSUID, true) {
        Ok(()) => Ok(()),
        Err(Errno::NOSYS) => remount_top(root, MountFlags::NOSUID),
        Err(errno) => Err(errno),
    }
}

/// Mounts the tmpfs an empty root is made of, and returns a descriptor of it.
///
/// The mount profile names its bind sources as host paths, which resolve by
/// path until the pivot, so the root cannot be mounted over a host directory:
/// a source beneath that directory would be hidden. The tmpfs is created
/// detached instead, and attached on top of `/` itself. A path lookup starts at
/// the process's root, the mount beneath, and does not cross a mount stacked on
/// its starting point, so every host path resolves as it did before. The
/// descriptor is what reaches the new root, for the mount targets and the
/// pivot.
///
/// `nosuid` and `nodev` from the start: nothing in it is executable or a
/// device, and a mount the profile makes beneath it carries its own flags.
fn mount_empty_root() -> Result<OwnedFd, Errno> {
    let root = empty_tmpfs(
        mount::MountAttrFlags::MOUNT_ATTR_NOSUID | mount::MountAttrFlags::MOUNT_ATTR_NODEV,
    )?;
    attach_over_root(root.as_fd())?;
    Ok(root)
}

/// Clones the host's mount tree, makes every mount of the clone read-only and
/// `nosuid`, and attaches it on top of `/`, returning a descriptor of it.
///
/// The clone is taken in the sandbox's own mount namespace, after the
/// inherited tree was made private, so nothing done to it reaches the host.
/// The mounts the namespace copied are locked, which the clone keeps: a lock
/// refuses lifting a restriction, and this only adds them. Attached on top of
/// `/`, as the empty root is, every host path a bind of the profile names still
/// resolves on the host until the pivot.
///
/// There is no fallback below Linux 5.12. A remount by path reaches only the
/// top mount of a tree, and a root whose submounts stayed writable is not the
/// read-only host it is configured as, so `ENOSYS` fails the launch.
fn mount_host_root() -> Result<OwnedFd, Errno> {
    let tree = mount::open_tree(
        fs::CWD,
        c"/",
        mount::OpenTreeFlags::OPEN_TREE_CLONE
            | mount::OpenTreeFlags::OPEN_TREE_CLOEXEC
            | mount::OpenTreeFlags::AT_RECURSIVE,
    )?;
    mount_setattr(tree.as_fd(), MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID, true)?;
    attach_over_root(tree.as_fd())?;
    Ok(tree)
}

/// Creates a tmpfs of the sandbox's own, mode `0755`, detached, carrying
/// `attributes`, and returns a descriptor of it.
pub(super) fn empty_tmpfs(attributes: mount::MountAttrFlags) -> Result<OwnedFd, Errno> {
    fresh_mount(&FreshFs {
        fstype: c"tmpfs",
        params: &[FsParam::String(c"mode", c"0755")],
        attributes,
    })
}

/// Creates the filesystem instance `fs` describes, detached, and returns a
/// descriptor of its mount: how the launch makes every filesystem of the
/// sandbox's own, a raw mount's aside.
///
/// The instance belongs to the namespaces of the process that opens its
/// context, so a procfs made here presents this process's PID namespace. The
/// source is the type's name, as a `mount(2)` naming it would record, so the
/// sandbox's mount table reads as before. The mount is attached to nothing: the
/// caller attaches it onto a target's descriptor with [`attach`], and keeps the
/// descriptor of the mount where a later step reaches into it.
pub(super) fn fresh_mount(fs: &FreshFs) -> Result<OwnedFd, Errno> {
    let context = mount::fsopen(fs.fstype, mount::FsOpenFlags::FSOPEN_CLOEXEC)?;
    mount::fsconfig_set_string(&context, c"source", fs.fstype)?;
    for param in fs.params {
        match *param {
            FsParam::Flag(key) => mount::fsconfig_set_flag(&context, key)?,
            FsParam::String(key, value) => mount::fsconfig_set_string(&context, key, value)?,
        }
    }
    mount::fsconfig_create(&context)?;
    mount::fsmount(
        &context,
        mount::FsMountFlags::FSMOUNT_CLOEXEC,
        fs.attributes,
    )
}

/// Attaches the detached mount `root` names on top of `/`, as a root the
/// sandbox pivots into.
pub(super) fn attach_over_root(root: BorrowedFd<'_>) -> Result<(), Errno> {
    mount::move_mount(
        root,
        c"",
        fs::CWD,
        c"/",
        mount::MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
}

/// Makes the mount `target` names read-only, and only it: every mount made
/// beneath it keeps its own flags. That is an empty root once the profile is
/// in place, where a writable bind and the managed `/tmp` stay writable, and a
/// hidden directory, where a working tree bound back in stays writable.
fn read_only_mount(target: BorrowedFd<'_>) -> Result<(), Errno> {
    match mount_setattr(target, MOUNT_ATTR_RDONLY, false) {
        Ok(()) => Ok(()),
        Err(Errno::NOSYS) => remount_top(target, MountFlags::RDONLY),
        Err(errno) => Err(errno),
    }
}

/// `MOUNT_ATTR_RDONLY`: with `mount_setattr`, mark the mount read-only.
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID`: with `mount_setattr`, ignore set-user-ID and set-group-ID
/// bits and file capabilities on the mount.
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `AT_RECURSIVE`: apply a `mount_setattr` change to the whole mount subtree.
const AT_RECURSIVE: usize = 0x8000;
/// `AT_EMPTY_PATH`: operate on the mount the descriptor itself names.
const AT_EMPTY_PATH: usize = 0x1000;

/// The kernel's `struct mount_attr`, the fifth `mount_setattr` argument. Only
/// `attr_set` is used here; the rest are zero.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

// The layout must match the kernel's, or the attribute would be misread.
const _: () = assert!(size_of::<MountAttr>() == 32);

/// Sets `attr_set` on the mount `target` names, and with `recursive` on every
/// mount beneath it, through `mount_setattr`.
///
/// Only ever used to *add* a restriction, which is what makes the recursion
/// safe to apply without locked-flag handling: the call never clears a flag the
/// namespace holds locked.
///
/// Returns `Errno::NOSYS` on a kernel that predates `mount_setattr` (before
/// 5.12), which each caller answers with a top-level remount.
fn mount_setattr(target: BorrowedFd<'_>, attr_set: u64, recursive: bool) -> Result<(), Errno> {
    let attr = MountAttr {
        attr_set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let scope = if recursive { AT_RECURSIVE } else { 0 };
    // SAFETY: `target` is a descriptor naming a mount: the root, or a detached
    // tree. With AT_EMPTY_PATH and an empty path the call operates on that
    // mount, and with AT_RECURSIVE on its submounts too. The attr pointer and
    // its size describe a valid `struct mount_attr` for the duration of the
    // call.
    unsafe {
        syscalls::syscall!(
            Sysno::mount_setattr,
            target.as_raw_fd(),
            c"".as_ptr(),
            scope | AT_EMPTY_PATH,
            &attr as *const MountAttr,
            size_of::<MountAttr>()
        )
    }
    .map(|_| ())
    .map_err(sys::errno)
}

/// Remounts only the mount `target` names with `added` set, the fallback for a
/// kernel without `mount_setattr`. Submounts keep their own flags.
fn remount_top(target: BorrowedFd<'_>, added: MountFlags) -> Result<(), Errno> {
    let flags = remount_flags(fs::fstatvfs(target)?.f_flag, added);
    mount::mount_remount(fd_path(&target).as_cstr(), flags, c"")
}

/// Translates the flags `fstatvfs` observed on a mount into the flags a remount
/// of it must carry, `added` being the restriction the remount is for.
///
/// A remount in a user namespace must not clear the mount flags the namespace
/// holds locked (`nosuid`, `nodev`, ...), so the observed flags are carried
/// into the remount alongside the one being added. Atime flags are left
/// unspecified — the kernel preserves the existing atime settings on a remount
/// that names none — because `fstatvfs` reports raw `ST_*` bits, and
/// `ST_RELATIME` does not share `MS_RELATIME`'s value; the flags copied here
/// all have coinciding `ST_*` and `MS_*` values.
///
/// Split out from its callers because it is pure logic on a path no current
/// kernel takes: the fallback runs only below Linux 5.12, so the table is
/// testable where the remount around it is not.
fn remount_flags(observed: StatVfsMountFlags, added: MountFlags) -> MountFlags {
    let mut flags = MountFlags::BIND | added;
    for (statvfs_flag, mount_flag) in [
        (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
        (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
        (StatVfsMountFlags::NODEV, MountFlags::NODEV),
        (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
        (StatVfsMountFlags::SYNCHRONOUS, MountFlags::SYNCHRONOUS),
        (
            StatVfsMountFlags::MANDLOCK,
            MountFlags::PERMIT_MANDATORY_FILE_LOCKING,
        ),
    ] {
        if observed.contains(statvfs_flag) {
            flags |= mount_flag;
        }
    }
    flags
}

/// Opens a rootfs-relative path against the new-root descriptor, confining
/// symlink resolution to the rootfs.
fn open_in_root(root: BorrowedFd<'_>, path: &CStr, oflags: OFlags) -> Result<OwnedFd, Errno> {
    open_in_root_with(root, path, oflags | OFlags::CLOEXEC, Mode::empty())
}

/// [`open_in_root`] with an explicit creation mode.
///
/// The post-fork stage's own opener, rather than
/// `provision::containment::open_dir`: a mount target is whatever the caller
/// named, a file as readily as a directory, and the stage creates where asked
/// to, so the `O_DIRECTORY` that helper folds in would refuse half of them. The
/// lookup goes through [`resolve::openat2`] all the same, so a rename or a mount
/// elsewhere on the host racing a `..` step of the walk is retried rather than
/// failing the launch. It refuses a magic link by name, as that helper does: a
/// `/proc/*/fd/*` entry reopens whatever it names, from anywhere on the host,
/// and no mount target has a use for one. `RESOLVE_IN_ROOT` refuses one too on
/// every kernel so far, and the kernel documents that as subject to change.
fn open_in_root_with(
    root: BorrowedFd<'_>,
    path: &CStr,
    oflags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        root,
        path,
        oflags,
        mode,
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    )
}

/// Brings up the loopback interface in this process's network namespace,
/// through a throwaway datagram socket of it.
fn bring_up_loopback() -> Result<(), Errno> {
    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    super::netns::raise_interface(socket.as_fd(), *b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0")
        .map_err(|(_, errno)| errno)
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

#[cfg(test)]
mod tests {

    use super::fixture::open_root;
    use super::*;

    #[test]
    fn a_remount_carries_the_locked_flags_forward() {
        // Every remount is a bind remount adding one restriction, and each
        // locked flag the kernel reported must come back with it: a user
        // namespace refuses a remount that would clear one.
        assert_eq!(
            remount_flags(StatVfsMountFlags::empty(), MountFlags::RDONLY),
            MountFlags::BIND | MountFlags::RDONLY,
        );
        for (observed, expected) in [
            (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
            (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
            (StatVfsMountFlags::NODEV, MountFlags::NODEV),
            (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
            (StatVfsMountFlags::SYNCHRONOUS, MountFlags::SYNCHRONOUS),
            (
                StatVfsMountFlags::MANDLOCK,
                MountFlags::PERMIT_MANDATORY_FILE_LOCKING,
            ),
        ] {
            assert_eq!(
                remount_flags(observed, MountFlags::RDONLY),
                MountFlags::BIND | MountFlags::RDONLY | expected,
                "{observed:?}",
            );
        }
        // The rootfs's `nosuid` remount is the other user of the table, and it
        // must not make the root read-only along the way: only the restriction
        // it was asked for is added, and a read-only source is still carried
        // forward because clearing it is what a user namespace refuses.
        assert_eq!(
            remount_flags(StatVfsMountFlags::empty(), MountFlags::NOSUID),
            MountFlags::BIND | MountFlags::NOSUID,
        );
        assert_eq!(
            remount_flags(StatVfsMountFlags::RDONLY, MountFlags::NOSUID),
            MountFlags::BIND | MountFlags::NOSUID | MountFlags::RDONLY,
        );
    }

    #[test]
    fn a_mount_target_through_a_magic_link_is_refused_by_name() {
        // A procfs inside the root holds magic links, and a target named
        // through one is refused. `RESOLVE_IN_ROOT` alone refuses the jump with
        // `EXDEV`, a refusal the kernel reserves the right to lift; refused by
        // name, it is `ELOOP`.
        let root = open_root(std::path::Path::new("/"));
        let held =
            fs::open(c"/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).expect("the root opens");
        let path = std::ffi::CString::new(format!("proc/self/fd/{}", held.as_raw_fd()))
            .expect("the path holds no NUL");

        assert_eq!(
            open_in_root(root.as_fd(), &path, OFlags::PATH).map(drop),
            Err(Errno::LOOP),
        );
    }

    #[test]
    fn a_read_only_remount_leaves_the_atime_flags_unspecified() {
        // `ST_RELATIME` and `MS_RELATIME` do not share a value, so translating
        // the atime bits would set the wrong mount flag. The remount names none
        // and the kernel preserves what the mount already had.
        let atime = StatVfsMountFlags::RELATIME
            | StatVfsMountFlags::NOATIME
            | StatVfsMountFlags::NODIRATIME;
        assert_eq!(
            remount_flags(atime, MountFlags::RDONLY),
            MountFlags::BIND | MountFlags::RDONLY,
            "an atime bit reached the remount flags",
        );
    }
}
