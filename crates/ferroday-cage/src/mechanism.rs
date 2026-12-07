//! The sandbox launch mechanism: fork, the launch-stage pipes, and the
//! supervisor plumbing.
//!
//! This module is one of the crate's homes of `unsafe`. Its surface is the
//! calls whose soundness rests on the caller, each with its invariant
//! documented at the call site, in six kinds:
//!
//! - process creation and exec: `fork` and `clone`, `unshare`, `execve`, and
//!   the exit calls;
//! - signal state: the handlers, the signal mask, a signal descriptor, and
//!   `kill` and `tkill`;
//! - descriptors: the sweep and the closes after a fork, and taking ownership
//!   of a descriptor a call returned;
//! - hardening: Landlock's three syscalls, the seccomp install, and the
//!   notification listener's size query and `ioctl`s;
//! - calls rustix does not wrap: `keyctl`, `mount_setattr`, `getrusage`, the
//!   two socket options that name a unix socket's peer process and the pidfd
//!   request for its user namespace ([`sys`]), and the interface-flag `ioctl`s
//!   that bring a namespace's loopback up;
//! - one unchecked conversion: a C string formatted into a fixed buffer that
//!   holds its terminator.
//!
//! Everything after the fork runs in a child process under the constraints
//! documented in [`child`].
//! Every syscall the stages make themselves is issued with inline assembly,
//! through rustix's `linux_raw` backend or, for the calls rustix keeps to its
//! runtime module and those it does not wrap, the `syscalls` crate: [`sys`]
//! holds the process-level ones. Neither touches the libc `errno` slot, the
//! allocator, or a lock, which is what keeps the post-fork window
//! async-signal-safe. rustix selects that backend by target and build
//! configuration, not by the mere fact of depending on rustix, so a
//! compile-time guard (below) fails the build on any configuration where rustix
//! would fall back to its libc backend instead.
//!
//! One libc call remains, and it is the standard library's rather than the
//! stages': dropping an [`OwnedFd`] closes it through libc's `close`, which a
//! debug build precedes with an `fcntl` checking that the descriptor is open.
//! Both are async-signal-safe wrappers of a single syscall. Neither allocates
//! or takes a lock, and the `errno` either may write belongs to the one thread
//! the copy holds.
//!
//! A launch forks a short-lived stage that creates the namespaces and forks
//! the sandbox's long-lived processes (see [`child`] for the full process
//! tree). Four channels connect the caller to them, all created here before
//! the fork, and all above the standard streams' numbers (see
//! [`above_stdio`]):
//!
//! - the **report pipe** carries the setup's account of itself as a stream of
//!   little-endian records, each opening with a 4-byte tag: one for each
//!   file-bind target the setup created, one saying a gated command is held at
//!   its gate, and, when a step fails, that step as the last record — step
//!   discriminant, errno, detail index. A successful `execve` closes the last
//!   write end, so end-of-file with no failure means the command is running.
//!   See [`read_report`].
//! - the **status pipe** carries the command's outcome as one record of
//!   [`STATUS_RECORD_LEN`] bytes, little-endian: how it ended, the exit code
//!   or signal, and what it used. The supervisor writes it once it has
//!   collected the command's exit; see [`encode_status`].
//! - the **control socket** (a seqpacket pair) first delivers the
//!   supervisor's pidfd and host pid to the caller, then carries control
//!   requests toward the supervisor; its hangup is the caller-exit signal
//!   for [`stop_with_caller`].
//! - the supervisor's **pidfd** is the kill handle.
//!
//! A terminal launch adds a fifth, the **terminal channel** (a seqpacket pair):
//! the first process of the sandbox proper allocates the pseudoterminal from
//! the sandbox's own `/dev/ptmx` and sends its primary back over it, as one
//! message with the descriptor attached.
//!
//! [`stop_with_caller`]: crate::CageBuilder::stop_with_caller
//! [`read_report`]: protocol::read_report
//! [`encode_status`]: protocol::encode_status

#![allow(unsafe_code)]

// The post-fork stages are async-signal-safe only because rustix issues
// syscalls through its `linux_raw` backend (inline assembly; no libc `errno`
// slot, allocator, or locks). rustix falls back to its libc backend on targets
// it has no `linux_raw` support for, on the x32 and arm64-ILP32 ABIs (a 32-bit
// pointer on an otherwise-64-bit arch), under Miri, and when `rustix_use_libc`
// or `rustix_no_linux_raw` is set via `--cfg`. Any of those would silently
// invalidate the discipline documented in `child`, so fail the build instead.
// The default `linux_raw` architecture set is x86_64, x86, aarch64, arm, and
// riscv64; architectures rustix drives only through libc by default (powerpc,
// s390x, mips) are excluded here by omission. The one selector this cannot
// observe is rustix's own `use-libc` cargo feature, a deliberate opt-out that
// no default build enables. `sys` states the kernel's signal constants and
// structure layouts for exactly this set of architectures.
#[cfg(any(
    rustix_use_libc,
    rustix_no_linux_raw,
    miri,
    not(target_os = "linux"),
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
    )),
    all(target_arch = "x86_64", target_pointer_width = "32"),
    all(target_arch = "aarch64", target_pointer_width = "32"),
))]
compile_error!(
    "ferroday-cage requires rustix's linux_raw backend for post-fork \
     async-signal-safety, but this target or build configuration selects \
     rustix's libc backend. See the mechanism module documentation."
);

pub(crate) mod bounds;
mod cgroup;
mod child;
mod copyin;
mod diagnose;
#[cfg(feature = "tarball")]
mod export;
mod foreground;
pub(crate) mod frame;
mod gate;
#[cfg(feature = "hardening")]
mod harden;
mod launch;
#[cfg(feature = "hardening")]
mod listener;
pub(crate) mod netns;
mod overlay;
pub(crate) mod peer;
mod plan;
mod procfs;
mod protocol;
mod remove;
pub(crate) mod resolve;
pub(crate) mod seccomp;
pub(crate) mod sys;

pub(crate) use cgroup::{JoinProbe, probe_cgroup_join};
pub(crate) use copyin::{
    COPY_DIR, COPY_END, COPY_FIFO, COPY_FILE, COPY_LEAVE, COPY_LINK, COPY_OWN, COPY_SYMLINK,
    CopyFailure, start_copy_in,
};
pub(crate) use diagnose::wait_syscall_error;
#[cfg(feature = "tarball")]
pub(crate) use export::{
    ExportStep, FRAME_DIR, FRAME_END, FRAME_ERROR, FRAME_FILE, FRAME_LEAVE, FRAME_SYMLINK,
    REPLY_SEND, REPLY_SKIP, StartError, asks_for_file, kill_export, start_export,
};
pub(crate) use foreground::Foreground;
pub(crate) use gate::ChildMap;
#[cfg(feature = "hardening")]
pub(crate) use harden::probe_landlock_abi;
pub(crate) use launch::{Launched, PendingLaunch, spawn, spawn_pending};
pub(crate) use overlay::{
    MAX_LOWERS, OverlayProbe, overlay_work_dir, overlay_work_name, probe_overlay_mount,
    xattr_unsupported,
};
#[cfg(feature = "hardening")]
pub use plan::SockFilter;
pub(crate) use plan::{
    Arrival, Confinement, FreshFs, FsParam, IdentityPlan, JoinTarget, LaunchPlan, MS_REMOUNT,
    ManagedPlaceholders, ManagedTarget, MountAction, MountDir, MountOp, NestedMap, NestedPlan,
    OverlayPlan, PresentPlan, RlimitPlan, RootPlan, RunAsPlan, StdioPlan, raw_mount_flags,
};
#[cfg(feature = "hardening")]
pub(crate) use plan::{
    HardeningPlan, LandlockNetRule, LandlockRule, ReportedFilter, SeccompReports,
};
pub(crate) use procfs::{ProcfsProbe, probe_procfs_mount};
pub(crate) use protocol::{
    CONTROL_SIGNAL, CONTROL_TERMINATE, CreatedTarget, STATUS_RECORD_LEN, decode_status,
};
#[cfg(test)]
pub(crate) use protocol::{STATUS_EXITED, encode_status};
pub(crate) use remove::{RemoveFailure, delete_tree, remove_tree_mapped};

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::process::Signal;
use rustix::process::{self, Pid, WaitId, WaitIdOptions};

/// A process this caller forked, named by the pidfd its fork opened.
///
/// The pidfd comes from the fork itself
/// ([`sys::fork_with_pidfd`](sys::fork_with_pidfd)), so it refers to the
/// process from its first instant, whatever else in the caller waits for
/// children. Every signal and reap goes through it, so neither can reach a
/// process that took the pid after an application-wide reaper collected this
/// one first: a signal then answers `ESRCH`, and a reap `ECHILD`.
///
/// The pid is kept beside it for an identity-map delegate, which names the
/// process it maps by number. The delegate runs while the process is blocked at
/// its map gate, alive, so the number names this process while the delegate
/// uses it.
///
/// Every child the caller side forks is held as one of these: the launch stage;
/// the export, copy-in and removal helpers; the overlay, procfs, cgroup-join and
/// seccomp probes; and the helper that works in a sandbox's network namespace,
/// for the network stack's tap and for a pending launch's listener.
#[derive(Debug)]
pub(crate) struct Forked {
    /// The process's pid, for a delegate.
    pid: Pid,
    /// The process's pidfd, for everything else.
    pidfd: OwnedFd,
}

impl Forked {
    /// The process `pid` names, through the pidfd its fork opened.
    pub(crate) fn new(pid: Pid, pidfd: OwnedFd) -> Forked {
        Forked { pid, pidfd }
    }

    /// The process's pid, for a delegate that names it by number while it is
    /// alive.
    pub(crate) fn pid(&self) -> Pid {
        self.pid
    }

    /// Sends the process `SIGKILL`. A process that has already exited is not
    /// an error.
    pub(crate) fn kill(&self) {
        let _ = process::pidfd_send_signal(&self.pidfd, Signal::KILL);
    }

    /// Reaps the process, blocking until it exits, and returns its exit code:
    /// `None` where a signal ended it. A process something else already reaped
    /// answers `ECHILD`.
    pub(crate) fn reap(&self) -> Result<Option<i32>, Errno> {
        reap_via_pidfd(self.pidfd.as_fd())
    }

    /// The process's pidfd, to poll for its exit or to signal it.
    pub(crate) fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }
}

/// Moves a descriptor of the launch's own off the standard streams' numbers,
/// if it holds one: a close-on-exec copy at 3 or above takes its place, and the
/// standard number is closed again.
///
/// A descriptor is created at the lowest number free, so a caller that has
/// closed one of 0, 1 and 2 would find the next descriptor the launch creates
/// there. The launch keeps every one of its own above them instead, on both
/// sides of the fork:
///
/// - The sandbox's processes inherit the caller's descriptor table at the
///   fork, and the command stage `dup2`s the wired streams onto 0, 1 and 2. A
///   channel on one of them would be replaced in the command process, and one
///   on a stream the plan leaves inherited would reach the command. A report
///   pipe replaced that way ends early, and its end of input reads as a
///   successful exec.
/// - The caller's own table keeps a closed standard number closed. It is the
///   caller's to reuse, and a later launch that inherits the stream hands the
///   command nothing.
///
/// Every descriptor the launch creates passes through here: the channels
/// `fork_launch` creates, the handle's readiness set, and the cgroup's
/// descriptors. One created before the fork that cannot be moved fails the
/// launch, as its creation failing would. One the caller comes to hold once the
/// fork is behind it, the launch stage's pidfd, the supervisor's, a terminal's
/// primary, and what a pending launch opens into the sandbox's network
/// namespace, is moved where a number above the standard streams is free and
/// kept where the kernel put it where none is. The sandbox's processes never
/// hold such a descriptor, which is close-on-exec, so the second reason above
/// is the whole of its cost, and failing a launch already under way would
/// cost more than the number. A copy the standard library takes with `try_clone` or
/// `try_clone_to_owned`, as of the caller's terminal or of the supervisor's
/// pidfd, needs nothing more, since its search starts at 3.
///
/// The sandbox's side of the rule is the launch stage's: before it creates a
/// descriptor of its own, it holds every standard number the caller left closed
/// with a close-on-exec placeholder, so nothing a stage creates can land there.
pub(crate) fn above_stdio(fd: &mut OwnedFd) -> Result<(), Errno> {
    if fd.as_raw_fd() > STDERR_FILENO {
        return Ok(());
    }
    // The assignment drops the descriptor on the standard number, closing it.
    *fd = rustix::io::fcntl_dupfd_cloexec(&*fd, STDERR_FILENO + 1)?;
    Ok(())
}

/// The highest of the standard streams' descriptor numbers, standard error's.
pub(crate) const STDERR_FILENO: RawFd = 2;

/// Decides how the launch stage is reaped for a command that is now running.
///
/// Where an init supervises the command inside the sandbox's PID namespace
/// (`inside`), the launch stage has already exited and is reaped here,
/// best-effort in case the application reaps child processes of its own.
/// Otherwise, without a PID namespace or in a launch joining a running
/// sandbox, the launch stage stays outside as the command's parent and is
/// reaped by the handle once the status arrives, so it is returned.
fn reap_after(inside: bool, stage: Forked) -> Option<Forked> {
    if inside {
        let _ = stage.reap();
        None
    } else {
        Some(stage)
    }
}

/// Reaps the process a pidfd refers to, blocking until it exits, and returns
/// its exit code: `None` where a signal ended it.
///
/// Immune to pid reuse: the pidfd names the exact process, so unlike a raw
/// `waitpid` this cannot alias a pid a concurrent reaper freed and the OS
/// recycled for another same-parent child. A process already reaped answers
/// `ECHILD`.
pub(crate) fn reap_via_pidfd(pidfd: BorrowedFd<'_>) -> Result<Option<i32>, Errno> {
    frame::retry_on_intr!(process::waitid(WaitId::PidFd(pidfd), WaitIdOptions::EXITED))
        .map(|status| status.and_then(|status| status.exit_status()))
}

/// Blocks until the process a pidfd refers to has exited, retrying `EINTR`.
///
/// The process need not be the caller's child, and the namespace init is not,
/// so its exit is read rather than collected: a pidfd turns readable once its
/// process has exited, reaped or not.
pub(crate) fn await_exit(pidfd: BorrowedFd<'_>) -> Result<(), Errno> {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    frame::retry_on_intr!(rustix::event::poll(&mut fds, None)).map(drop)
}

/// Whether the process a pidfd refers to has exited, asked without waiting.
///
/// A failed poll answers `false`: the callers act only on a process known to
/// be gone.
pub(crate) fn has_exited(pidfd: BorrowedFd<'_>) -> bool {
    exits_within(pidfd, Duration::ZERO)
}

/// Whether the process a pidfd refers to exits within `patience`, waiting no
/// longer than that for it; [`has_exited`] asks without waiting.
///
/// A failed poll answers `false`, as there, and so does a signal interrupting
/// the wait: the callers act only on a process known to be gone.
pub(crate) fn exits_within(pidfd: BorrowedFd<'_>, patience: Duration) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    matches!(
        rustix::event::poll(&mut fds, Some(&crate::poll::timeout(patience))),
        Ok(ready) if ready > 0
    )
}

/// Whether the process a pidfd refers to is known to be running: a poll asked
/// now answers that it has not exited.
///
/// [`has_exited`] read from the other side. Both answer `false` where the poll
/// fails, since each caller acts only on what it knows: [`peer`] trusts a
/// reading of a process's namespace by its pid only while the process is known
/// to hold that pid.
pub(crate) fn is_running(pidfd: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    matches!(
        rustix::event::poll(&mut fds, Some(&crate::poll::timeout(Duration::ZERO))),
        Ok(0)
    )
}
