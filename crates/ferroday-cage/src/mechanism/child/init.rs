//! The sandbox's init: PID 1 of its PID namespace.
//!
//! [`stage_init`] leaves the caller's session or process group, performs the
//! sandbox setup, forks the command as PID 2 once the launch stage is gone, and
//! supervises it from inside. [`hold_sandbox`] is the init of a sandbox started
//! with no command of its own, which supervises the sandbox until it is ended.

use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::process::{self, Pid, PidfdFlags, Signal, WaitOptions};

use super::super::protocol::{report, report_held};
use super::super::{frame, sys};
use super::Context;
use super::command::{await_proceed, exec_command};
use super::session::{await_launch_stage, open_terminal, start_own_session, take_process_group};
use super::setup::setup_sandbox;
use super::signals::{SUPERVISOR_MASK, replace_mask, watch_children};
use super::supervisor::{Role, supervise, supervisor_hygiene};
use super::userns::{NestedSeam, delegate_nested_map, nested_seam};
use crate::error::SetupStep;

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
pub(super) fn stage_init(context: &Context<'_>, launch_stage: Option<OwnedFd>) -> ! {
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
/// The caller side's
/// [`abandon_gated_child`](crate::mechanism::gate::abandon_gated_child) does the same
/// for its own children, through the pidfds their forks opened, because the
/// caller may run a reaper of its own. The command needs none: it is this
/// process's unreaped child process until the wait below, and nothing else in
/// this process reaps, so the number names nothing else.
pub(super) fn abandon_command(command: Pid) {
    let _ = process::kill_process(command, Signal::KILL);
    let _ = frame::retry_on_intr!(process::waitpid(Some(command), WaitOptions::empty()));
}
