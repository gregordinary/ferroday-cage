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
//! command as PID 2, and then supervises: collecting
//! orphaned descendants, forwarding termination requests, watching the
//! control socket for caller exit, and reporting the command's wait status
//! over the status pipe before exiting. Its exit tears the namespace down, so
//! processes the command left running are terminated by the kernel. An init that
//! took a process group of its own in the caller's session forks the command
//! only once stage A is gone; see
//! [`await_launch_stage`](session::await_launch_stage).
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
//! Every stage runs under the post-fork rule [`postfork`](super) states, over
//! data the caller froze before the fork.
//!
//! Mount targets are resolved against the new-root descriptor with `openat2`
//! and `RESOLVE_IN_ROOT`, so an absolute symlink inside the rootfs resolves
//! within the rootfs and cannot reach the host tree during the pre-pivot
//! window. A target beneath an earlier mount of the profile is resolved from
//! that mount's own descriptor, which the setup keeps while a
//! later step needs it, so it lands in that mount whatever renames the
//! directories above it meanwhile, and a symlink that leads out of the mount is
//! followed as the command follows it; see [`Profile`]. What a step mounts is
//! made detached and attached onto the resolved descriptor with `move_mount`: a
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
mod init;
mod join;
mod keyring;
mod launch;
mod mount;
mod profile;
mod reach;
mod session;
mod setup;
mod signals;
mod stack;
mod supervisor;
mod targets;
mod userns;

pub(super) use descriptors::sweep_fds_keeping;
pub(in crate::mechanism) use launch::stage_a;
pub(super) use mount::privatize_mounts;
pub(in crate::mechanism) use mount::{
    Setattr, attach, attach_over_root, empty_tmpfs, fresh_mount, open_frozen,
};
pub(in crate::mechanism) use profile::MountSlot;
#[cfg(feature = "subid")]
pub(super) use signals::replace_mask;
pub(in crate::mechanism) use signals::reset_signals;
pub(in crate::mechanism) use stack::{StackBuf, fd_path};
pub(in crate::mechanism) use userns::{
    HOST_PROCFS, MapDuty, MapFailure, MapStep, enter_mapped_namespace,
};

use std::os::fd::BorrowedFd;

use rustix::io::Errno;

use super::sys;
use crate::error::SetupStep;
use crate::mechanism::plan::{JoinTarget, LaunchPlan};
use crate::mechanism::protocol::report;

/// Everything the stages take from the caller: the frozen plan plus the pointer
/// arrays, identity-map lines, and channel descriptors it assembles immediately
/// before the fork.
pub(in crate::mechanism) struct Inherited<'a> {
    pub(in crate::mechanism) plan: &'a LaunchPlan,
    /// NUL-terminated `argv` pointer array over `plan.program` and
    /// `plan.args`.
    pub(in crate::mechanism) argv: &'a [*const u8],
    /// NUL-terminated `envp` pointer array over `plan.env`.
    pub(in crate::mechanism) envp: &'a [*const u8],
    /// The single-identity uid map line, `0 <euid> 1`; empty for a range
    /// map, which is written by the caller's delegate instead.
    pub(in crate::mechanism) uid_line: &'a [u8],
    /// The single-identity gid map line, `0 <egid> 1`; empty for a range
    /// map.
    pub(in crate::mechanism) gid_line: &'a [u8],
    /// Sandbox end of the control socket.
    pub(in crate::mechanism) control_fd: BorrowedFd<'a>,
    /// The shared `/dev/null` descriptor: the null stdin disposition, the
    /// placeholders [`hold_closed_streams`] holds closed standard numbers
    /// with, and the supervisor's own stdio.
    ///
    /// [`hold_closed_streams`]: crate::mechanism::postfork::child::descriptors::hold_closed_streams
    pub(in crate::mechanism) null_fd: BorrowedFd<'a>,
    /// Whether the command's standard output and error are captured, on pipes
    /// the launch stage makes with the others; see [`Context`].
    pub(in crate::mechanism) observe: bool,
    /// The sandbox's end of the proceed gate, when the launch is gated: the
    /// command stage blocks on it before `execve` until the caller releases it,
    /// the window in which a userspace network stack is attached.
    pub(in crate::mechanism) proceed_fd: Option<BorrowedFd<'a>>,
    /// Stage A's end of the map gate, when a delegate writes the map: stage
    /// A signals ready on it after unsharing and blocks until the caller's
    /// delegate has established the identity map.
    pub(in crate::mechanism) map_gate_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard input, when the plan names one: kept
    /// through the descriptor sweep and duplicated onto the command's file
    /// descriptor 0 alongside the capture pipes.
    pub(in crate::mechanism) stdin_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard output, when the plan names one, on the
    /// same terms as [`stdin_fd`](Self::stdin_fd).
    pub(in crate::mechanism) stdout_fd: Option<BorrowedFd<'a>>,
    /// The caller-supplied standard error, when the plan names one.
    pub(in crate::mechanism) stderr_fd: Option<BorrowedFd<'a>>,
    /// The pseudoterminal to allocate, when this is a terminal launch: the first
    /// process of the sandbox proper allocates it once the root is in place,
    /// makes it the session's controlling terminal, and the command wires its
    /// replica onto all three standard streams.
    pub(in crate::mechanism) terminal: Option<&'a crate::terminal::Terminal>,
    /// The sandbox end of the terminal channel, when this is a terminal launch:
    /// the primary of the pseudoterminal goes back to the caller over it.
    pub(in crate::mechanism) terminal_channel_fd: Option<BorrowedFd<'a>>,
    /// The sandbox end of the listener channel, where a seccomp filter's
    /// refusals are reported: the command stage sends the filter's listener
    /// back over it. Every other process of the launch closes its copy, so the
    /// caller reads end-of-file where the command stage fails first.
    pub(in crate::mechanism) listener_channel_fd: Option<BorrowedFd<'a>>,
    /// Whether the init makes its process group the foreground of the caller's
    /// terminal, standard input: the caller decided at the launch that it
    /// lends the terminal, as [`Foreground`](crate::mechanism::Foreground) describes.
    pub(in crate::mechanism) take_foreground: bool,
    /// One slot per op of the mount profile, allocated by the caller, where the
    /// setup keeps the descriptor of what an op mounted while a later step
    /// resolves a path beneath it, and a hidden directory's tmpfs until the
    /// profile is in place and the tmpfs is made read-only. The caller's copy
    /// stays empty.
    pub(in crate::mechanism) mounts: &'a [MountSlot],
    /// The `cgroup.procs` of the sandbox's leaf cgroup, when the launch has a
    /// cgroup: the launch stage writes itself into it before anything else.
    pub(in crate::mechanism) cgroup_procs_fd: Option<BorrowedFd<'a>>,
    /// What an `ENOSYS` from `mount_setattr` means, read from the kernel's
    /// release before the fork.
    pub(in crate::mechanism) setattr: Setattr,
    /// The process that holds a running sandbox's namespaces, when this
    /// launch is a further command joining that sandbox rather than a sandbox
    /// of its own: its init, or without a PID namespace the launch stage that
    /// supervises its first command from outside. The launch stage joins those
    /// namespaces in place of creating its own; see [`join_sandbox`].
    ///
    /// [`join_sandbox`]: crate::mechanism::postfork::child::join::join_sandbox
    pub(in crate::mechanism) join: Option<JoinTarget<'a>>,
}

/// Everything the stages touch: what the caller assembled, and the pipes the
/// launch stage makes first of all.
///
/// The end of each of these pipes says something: that the command is running,
/// that its supervisor is gone, that its output is complete. So no process but
/// the launch's may hold a write end. The caller could not promise that of a
/// pipe of its own: a fork copies the whole descriptor table, and a process
/// another of its threads forks before it closes the write ends keeps a copy for
/// as long as it lives. The stage therefore makes the pipes itself, and the
/// caller is handed the read ends alone; see [`stage_a`].
pub(super) struct Context<'a> {
    /// What the caller assembled before the fork.
    inherited: &'a Inherited<'a>,
    /// Write end of the report pipe.
    report_fd: BorrowedFd<'a>,
    /// Write end of the status pipe.
    status_fd: BorrowedFd<'a>,
    /// Write end of the captured standard output, when observing.
    capture_stdout_fd: Option<BorrowedFd<'a>>,
    /// Write end of the captured standard error, when observing.
    capture_stderr_fd: Option<BorrowedFd<'a>>,
}

impl<'a> std::ops::Deref for Context<'a> {
    type Target = Inherited<'a>;

    fn deref(&self) -> &Inherited<'a> {
        self.inherited
    }
}

impl Context<'_> {
    /// Whether the process that forks the command gives it a process group of
    /// its own in the caller's session: the init, or for a joining launch the
    /// command itself; see [`LaunchPlan::own_process_group`].
    fn own_process_group(&self) -> bool {
        self.plan.own_process_group(self.terminal.is_some())
    }

    /// Whether this launch joins a running sandbox; see
    /// [`join`](Inherited::join).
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
    ///
    /// [`withhold_stage`]: crate::mechanism::postfork::child::signals::withhold_stage
    fn holds_sandbox(&self) -> bool {
        matches!(
            self.plan.confinement,
            crate::mechanism::Confinement::Container
        ) && !self.joins()
            && !self.plan.pid_namespace
    }
}

/// A failed setup step: the step, the errno, and the 1-based index of the
/// subject it was operating on within its own list — the mount op, the resource
/// limit, the Landlock rule — or zero when the step has no subject.
pub(super) type Failure = (SetupStep, Errno, u32);

/// Ends a stage at the step that failed: writes the failure record to the
/// report pipe and exits with 127, a status the caller does not read, since
/// the record says what failed.
///
/// A stage calls it where the step fails, so nothing the stage holds is
/// closed before the record is written. A descriptor a stage holds can be its
/// end of a channel another process waits on, such as the command's end of
/// the gate its nested map is established across; closed first, it would let
/// that process fail as well and report first. The launch stage returns its
/// failures to its edge instead, since it ends what it forked before it
/// returns.
fn fail(context: &Context<'_>, (step, errno, detail): Failure) -> ! {
    report(context.report_fd, step, errno, detail);
    sys::exit_group(127)
}

/// The detail a [`Failure`] on the `index`th subject of its list carries: the
/// subject's position counted from one, which the caller resolves against the
/// list's labels, or zero, which names no subject, for a position past `u32`.
fn detail(index: usize) -> u32 {
    u32::try_from(index)
        .ok()
        .and_then(|index| index.checked_add(1))
        .unwrap_or(0)
}

/// Helpers the unit tests of the post-fork stages' modules share.
#[cfg(test)]
mod fixture;
