//! A host program's post-fork half: the process that runs the program and
//! keeps its outcome for the caller.

use std::ffi::CStr;
use std::os::fd::{AsRawFd, BorrowedFd};

use rustix::io::Errno;
use rustix::process::{self, WaitOptions};

use super::child::{replace_mask, reset_signals, sweep_fds_keeping};
use super::sys::{self, Fork, SigSet};
use super::{frame, frame::retry_on_intr};

/// What a program is run with, assembled by the caller before the fork.
pub(in crate::mechanism) struct Invocation<'a> {
    /// The program's path.
    pub(in crate::mechanism) path: &'a CStr,
    /// Its arguments, the program's own name first, null-terminated.
    pub(in crate::mechanism) argv: &'a [*const u8],
    /// Its environment, null-terminated.
    pub(in crate::mechanism) envp: &'a [*const u8],
    /// What it reads: `/dev/null`.
    pub(in crate::mechanism) stdin: BorrowedFd<'a>,
    /// The write end of the pipe its standard output goes to.
    pub(in crate::mechanism) stdout: BorrowedFd<'a>,
    /// The write end of the pipe its standard error goes to.
    pub(in crate::mechanism) stderr: BorrowedFd<'a>,
    /// The write end of the pipe that says why it could not be run, as one
    /// little-endian `i32` errno.
    pub(in crate::mechanism) failure: BorrowedFd<'a>,
}

/// The keeper: forks the process that runs the program, waits for it, and
/// returns the code to exit with, the program's own or 128 and the signal that
/// ended it.
///
/// The program is the keeper's child and not the caller's because an `execve`
/// gives a process `SIGCHLD` as its exit signal, whatever it was forked with.
/// The caller may ignore that signal or reap whatever exits. The keeper does
/// neither, and its own exit is the caller's alone to collect; see
/// [`sys::fork_unseen`].
pub(in crate::mechanism) fn keep(invocation: &Invocation<'_>) -> i32 {
    // Every disposition at its default before the program is forked: a `SIGCHLD`
    // ignored here would have the kernel take the program's exit, and an
    // ignored signal survives the program's `execve`.
    if let Err(errno) = reset_signals(&SigSet::empty()) {
        return refuse(invocation, errno);
    }
    let kept = [
        invocation.stdin,
        invocation.stdout,
        invocation.stderr,
        invocation.failure,
    ]
    .map(|fd| fd.as_raw_fd());
    if let Err(errno) = sweep_fds_keeping(&kept) {
        return refuse(invocation, errno);
    }
    // SAFETY: the new process runs `run`, which makes raw syscalls over the
    // data the caller froze, and ends in `execve` or `exit_group`.
    let program = match unsafe { sys::fork() } {
        Err(errno) => return refuse(invocation, errno),
        Ok(Fork::Child) => sys::in_child(|| run(invocation)),
        Ok(Fork::ParentOf(program)) => program,
    };
    match retry_on_intr!(process::waitpid(Some(program), WaitOptions::empty())) {
        Ok(Some((_, status))) => status
            .exit_status()
            .or_else(|| {
                status
                    .terminating_signal()
                    .map(|signal| signal.saturating_add(128))
            })
            .unwrap_or(EXIT_REFUSED),
        Ok(None) => EXIT_REFUSED,
        Err(errno) => refuse(invocation, errno),
    }
}

/// Wires the program's standard streams and executes it, exiting with the
/// reason reported where it cannot.
fn run(invocation: &Invocation<'_>) {
    let wired = rustix::stdio::dup2_stdin(invocation.stdin)
        .and_then(|()| rustix::stdio::dup2_stdout(invocation.stdout))
        .and_then(|()| rustix::stdio::dup2_stderr(invocation.stderr))
        // The fork blocked every signal, and the program starts with none
        // blocked. Every disposition is the default, so unblocking runs
        // nothing.
        .and_then(|()| replace_mask(&SigSet::empty()));
    let errno = match wired {
        Err(errno) => errno,
        // SAFETY: the caller null-terminated both arrays over strings it holds
        // for the keeper's lifetime, and this process has a copy of them.
        Ok(()) => unsafe {
            sys::execve(
                invocation.path,
                invocation.argv.as_ptr(),
                invocation.envp.as_ptr(),
            )
        },
    };
    sys::exit_group(refuse(invocation, errno));
}

/// Reports that the program could not be run, and answers the code to exit
/// with.
fn refuse(invocation: &Invocation<'_>, errno: Errno) -> i32 {
    let _ = frame::write_full(invocation.failure, &errno.raw_os_error().to_le_bytes());
    EXIT_REFUSED
}

/// The code of a keeper that ran no program. The caller reads the reason, not
/// the code.
const EXIT_REFUSED: i32 = 127;
