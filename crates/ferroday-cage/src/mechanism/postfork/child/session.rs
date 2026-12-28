//! The sandbox's place among the caller's sessions and process groups, and its
//! terminal.
//!
//! The first process of a sandbox either starts a session of the sandbox's own
//! ([`start_own_session`]) or moves into a process group of its own in the
//! caller's, taking the caller's terminal where the caller lent it
//! ([`take_process_group`]); an init that took a group forks the command only
//! once the launch stage has exited ([`await_launch_stage`]). A terminal launch
//! allocates its pseudoterminal from the sandbox's own `/dev/ptmx`, makes it
//! the session's controlling terminal, and sends the primary to the caller
//! ([`open_terminal`]).

use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::{fs, process, termios};

use super::super::frame;
use super::{Context, Failure};
use crate::error::SetupStep;

/// Starts a session of this sandbox's own, when the plan asks for one.
///
/// A controlling terminal is reached through the session rather than through
/// the filesystem, so neither a namespace nor a swapped root affects it: without
/// this, a sandbox whose caller redirected every standard stream can still open
/// the caller's terminal through `/dev/tty` — the character device `5:0`, whose
/// open returns whatever the opening process's controlling terminal is — read
/// what is typed at it, and push characters into its input queue with `TIOCSTI`
/// for the caller's shell to run afterwards. In a session of its own the sandbox
/// has no controlling terminal at all: `/dev/tty` fails with `ENXIO`, and
/// `TIOCSTI` is refused on every terminal descriptor, since the kernel grants it
/// only for the caller's own controlling terminal.
///
/// Called by the first process of the sandbox proper — the namespace init, or
/// the command stage where there is none — so the whole sandbox shares the
/// session and every process it starts inherits it. That process is a fresh
/// fork and so not a process group leader, which is the one thing that would
/// fail the call.
///
/// The plan asks for this exactly when the command does not inherit the
/// caller's standard input; see
/// [`LaunchPlan::own_session`](crate::mechanism::LaunchPlan::own_session). A
/// terminal launch asks for it too, whatever the plan says: the pseudoterminal
/// must be the controlling terminal of a session the sandbox owns, and the
/// default standard-input disposition would otherwise leave the launch in the
/// caller's. [`open_terminal`] takes that terminal later, once the root it is
/// allocated from is in place.
///
/// A launch that keeps the caller's session leaves only the caller's process
/// group, where it has a PID namespace; see [`take_process_group`].
pub(super) fn start_own_session(context: &Context<'_>) -> Result<(), Failure> {
    if context.plan.own_session || context.terminal.is_some() {
        process::setsid()
            .map(|_| ())
            .map_err(|errno| (SetupStep::NewSession, errno, 0))?;
    }
    Ok(())
}

/// Moves the sandbox into a process group of its own, in the caller's session,
/// and gives that group the caller's terminal where the caller lent it.
///
/// A signal sent to a process group reaches every member, whatever PID
/// namespace it sends from: `kill(0, sig)` goes to the sender's own group with
/// no namespace filter, and a command running as the caller's own uid passes
/// the permission check. A sandbox left in the caller's group could therefore
/// signal the caller and every process beside it, the way an interrupt typed at
/// the terminal reaches them all. In a group of its own, a signal it sends to
/// its group reaches the sandbox's own processes, and one sent to any other
/// group names a group its PID namespace cannot see. The command and every
/// process it starts inherit the group.
///
/// Only the launches that keep the caller's session need this, and only where
/// the sandbox has a PID namespace; see
/// [`LaunchPlan::own_process_group`](crate::mechanism::LaunchPlan::own_process_group).
/// A session of the sandbox's own is a process group of its own already, and
/// without a PID namespace the command shares the caller's PID space and can
/// name the caller's processes directly, which a group does not change.
///
/// The group takes the terminal's foreground when
/// [`take_foreground`](super::Inherited::take_foreground) says the caller lent it, so a
/// `^C` typed at the terminal reaches the command and a read of the terminal
/// is not a background read. It does so before the command exists, so the
/// command never touches the terminal from a background group.
///
/// Called by the init, first, or for a launch that joins a running sandbox by
/// its command, first, with every signal still blocked as the fork left it, and
/// that is a requirement rather than an order of convenience. The group
/// is a background group of the terminal until the call that makes it the
/// foreground, and the kernel answers that call from a background group by
/// sending `SIGTTOU` to the group and restarting the call, unless the caller
/// blocks or ignores the signal. The init, the namespace's PID 1, ignores a
/// signal at its default disposition, so with `SIGTTOU` unblocked the call
/// would restart forever, and a joining command, which is no PID 1, would be
/// stopped. Blocked, the kernel lets the call through.
///
/// The init's own `setpgid` creates the group, and the launch stage does not
/// set it a second time from outside, as a shell does for a job it is about to
/// hand the terminal. A shell needs the second call because the shell itself
/// acts on the group next; here nothing outside the init acts on it before the
/// init has created it, and the init takes the foreground itself.
pub(super) fn take_process_group(context: &Context<'_>) -> Result<(), Failure> {
    if !context.own_process_group() {
        return Ok(());
    }
    process::setpgid(None, None).map_err(|errno| (SetupStep::NewProcessGroup, errno, 0))?;
    if context.take_foreground {
        // The group just made is this process's, and has its pid.
        termios::tcsetpgrp(rustix::stdio::stdin(), process::getpid())
            .map_err(|errno| (SetupStep::TakeForeground, errno, 0))?;
    }
    Ok(())
}

/// Waits until the launch stage has exited, through the pidfd of it the init
/// inherited.
///
/// The launch stage, in the caller's process group, is the init's parent until
/// it exits, and its exit is what usually leaves the sandbox's group without a
/// member whose parent is in another group of the same session: an orphaned
/// group, in the kernel's terms. The kernel discards the terminal's stop
/// signals for such a group, which is what makes `^Z` harmless there. At the
/// moment a group becomes orphaned, though, it sends `SIGHUP` and then
/// `SIGCONT` to the whole group if any member is stopped. A command forked
/// before the launch stage exits could be stopped by a `^Z` in that window and
/// then hung up as the stage exits. Forked only afterwards, the command is
/// never a member at that moment, and the init itself is never stopped by the
/// terminal.
pub(super) fn await_launch_stage(launch_stage: Option<OwnedFd>) -> Result<(), Failure> {
    if let Some(stage) = launch_stage {
        crate::mechanism::await_exit(stage.as_fd())
            .map_err(|errno| (SetupStep::AwaitLaunchStage, errno, 0))?;
    }
    Ok(())
}

/// Allocates the pseudoterminal of a terminal launch, makes it this session's
/// controlling terminal, and sends its primary to the caller, returning the
/// replica for the command. `None` for every other launch.
///
/// Called by the first process of the sandbox proper, after its setup: the init
/// where there is a PID namespace, and the command stage where there is none,
/// in a restriction as in a container. After the setup, because the
/// `/dev/ptmx` the allocation opens has to be the one the command will see,
/// which in a container exists only once the root is swapped. In this process,
/// because it is the session leader [`start_own_session`] made, and `TIOCSCTTY`
/// succeeds only for a session leader. With a PID namespace the command is a
/// fork of this process and not a leader itself, so the controlling terminal is
/// taken here, as a property of the session the command then inherits.
///
/// Under a [`run_as`](crate::CageBuilder::run_as) identity the replica is given
/// to that identity, as a login's terminal is given to the user logging in, so
/// the command can open its terminal by the path `ttyname` reports. Its mode is
/// the managed `devpts` instance's `0620`. Under a
/// [`present_as`](crate::CageBuilder::present_as) identity there is nothing to
/// give: the sandbox's namespace maps no id but its own root, which the
/// replica already belongs to, and the command's nested map presents that root
/// as the presented identity, which a matching run-as identity is. The replica
/// is the command's as it stands.
///
/// The controlling terminal is taken before the primary is sent, so the caller
/// never holds a terminal whose setup then failed. The primary and this
/// process's copy of the channel close once it is sent: the caller's end of the
/// primary is the only one, and end-of-file on it means the last replica closed.
pub(super) fn open_terminal(context: &Context<'_>) -> Result<Option<OwnedFd>, Failure> {
    let (Some(terminal), Some(channel)) = (context.terminal, context.terminal_channel_fd) else {
        return Ok(None);
    };
    let (primary, replica) = crate::terminal::allocate(terminal)
        .map_err(|errno| (SetupStep::AllocateTerminal, errno, 0))?;
    if let Some(run_as) = &context.plan.run_as
        && context.plan.present_as.is_none()
    {
        fs::fchown(&replica, Some(run_as.uid), Some(run_as.gid))
            .map_err(|errno| (SetupStep::AllocateTerminal, errno, 0))?;
    }
    process::ioctl_tiocsctty(&replica)
        .map_err(|errno| (SetupStep::SetControllingTerminal, errno, 0))?;
    frame::send_with_fd(
        channel,
        &[crate::mechanism::protocol::TERMINAL_BYTE],
        primary.as_fd(),
    )
    .map_err(|errno| (SetupStep::SendTerminal, errno, 0))?;
    drop(primary);
    // SAFETY: the raw descriptor is this process's own copy of the channel's
    // sandbox end, closed exactly once here and never used again in this
    // process.
    unsafe { rustix::io::close(channel.as_raw_fd()) };
    Ok(Some(replica))
}
