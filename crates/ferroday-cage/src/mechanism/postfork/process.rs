//! A process the caller forked, as the caller holds it.
//!
//! [`Forked`] names the process by the pidfd its fork opened, so a signal or a
//! wait reaches that process and no other that took its pid. The functions
//! beside it ask a pidfd whether its process has exited, wait for it, and
//! collect it. [`above_stdio`] moves a descriptor of the launch's own off the
//! standard streams' numbers.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::process::{self, Pid, Signal, WaitId, WaitIdOptions};

use super::frame;

/// A process this caller forked, named by the pidfd its fork opened.
///
/// The pidfd comes from the fork itself
/// ([`sys::fork_with_pidfd`](crate::mechanism::sys::fork_with_pidfd)), so it
/// refers to the process from its first instant, whatever else in the caller
/// waits for children. Every signal and reap goes through it, so neither can
/// reach a process that took the pid after an application-wide reaper collected
/// this one first: a signal then answers `ESRCH`, and a reap `ECHILD`. A child
/// whose exit code is its answer comes from
/// [`sys::fork_unseen`](crate::mechanism::sys::fork_unseen), which no such
/// reaper sees.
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
    pub(in crate::mechanism) pidfd: OwnedFd,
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
/// Every descriptor the launch creates passes through here: the channels between
/// the caller and any child it forks, which `mechanism::channel` makes, the
/// handle's readiness set, and the cgroup's descriptors. One created before the
/// fork that cannot be moved fails the launch, as its creation failing would.
/// One the caller comes to hold once the fork is behind it, the launch stage's
/// pidfd, the supervisor's, a terminal's primary, and what a pending launch
/// opens into the sandbox's network namespace, is moved where a number above
/// the standard streams is free and kept where the kernel put it where none is.
/// The sandbox's processes never hold such a descriptor, which is
/// close-on-exec, so the second reason above is the whole of its cost, and
/// failing a launch already under way would cost more than the number. A copy
/// the standard library takes with `try_clone` or `try_clone_to_owned`, as of
/// the caller's terminal or of the supervisor's pidfd, needs nothing more,
/// since its search starts at 3.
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
pub(in crate::mechanism) fn reap_after(inside: bool, stage: Forked) -> Option<Forked> {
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
///
/// The wait asks for every child, `__WALL`, since one that
/// [`sys::fork_unseen`](crate::mechanism::sys::fork_unseen) made has no exit
/// signal, and a plain wait passes over it.
pub(crate) fn reap_via_pidfd(pidfd: BorrowedFd<'_>) -> Result<Option<i32>, Errno> {
    collect(pidfd, WaitIdOptions::EXITED)
}

/// Reaps the process a pidfd refers to where it can be reaped now, and leaves
/// it where it cannot.
///
/// For a process known to have exited that need not be the caller's child. An
/// exited child can still hold a wait up: where a process that is not its
/// parent traces it, the kernel holds its exit back from its parent until the
/// tracer lets go, while its pidfd already reads as exited.
pub(crate) fn collect_exited(pidfd: BorrowedFd<'_>) {
    let _ = collect(pidfd, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
}

/// The wait [`reap_via_pidfd`] and [`collect_exited`] make.
fn collect(pidfd: BorrowedFd<'_>, options: WaitIdOptions) -> Result<Option<i32>, Errno> {
    let options = options | WaitIdOptions::from_bits_retain(WALL);
    frame::retry_on_intr!(process::waitid(WaitId::PidFd(pidfd), options))
        .map(|status| status.and_then(|status| status.exit_status()))
}

/// `__WALL`: wait for a child whatever its exit signal. `waitid` takes it from
/// Linux 4.7, below the crate's kernel floor.
const WALL: u32 = 0x4000_0000;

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
///
/// [`peer`]: crate::mechanism::peer
pub(crate) fn is_running(pidfd: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    matches!(
        rustix::event::poll(&mut fds, Some(&crate::poll::timeout(Duration::ZERO))),
        Ok(0)
    )
}
