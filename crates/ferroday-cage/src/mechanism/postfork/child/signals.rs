//! The signal state of the processes forked for a launch.
//!
//! A fork carries the caller's handlers and mask into the child, so every
//! forked child starts from [`reset_signals`]: each disposition back to the
//! default, under a mask of the child's choosing. A supervisor runs under
//! [`SUPERVISOR_MASK`] and reads `SIGCHLD` from a descriptor
//! ([`watch_children`]); one that supervises from outside the sandbox also
//! ignores every other signal ([`ignore_outside_signals`]), the immunity a PID
//! namespace's init has by construction. The command keeps every signal blocked
//! until it is not dumpable ([`withhold_image`]), so that none can have the
//! kernel dump a copy of the caller's address space.

use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::process::{self, Signal};

use super::super::sys::{self, Disposition, How, SigSet};
use super::Failure;
use crate::error::SetupStep;

/// The signal mask every supervisor runs under: `SIGCHLD` alone.
///
/// The supervisor reads `SIGCHLD` from a descriptor, which sees a signal only
/// while it is blocked; see [`watch_children`]. Its disposition stays the
/// default in every process here, because the disposition decides who reaps
/// the supervisor's children: ignored, the kernel would collect the command
/// itself, and the supervisor's wait would never see its status.
pub(super) const SUPERVISOR_MASK: SigSet = SigSet::of(&[Signal::CHILD]);

/// Ignores every signal but `SIGCHLD`, then unblocks all but `SIGCHLD`: the
/// outside supervisor's immunity, the one the init has as PID 1.
///
/// The init is immune by construction. A namespace's PID 1 is never sent a
/// signal it has left at the default, from inside the namespace or above it,
/// except `SIGKILL` and `SIGSTOP` from above. The launch stage, supervising from
/// outside, is an ordinary member of the caller's process group, and a signal
/// sent to that group would end it as it ends the caller: an interrupt typed at
/// the caller's terminal, a hangup, a shell's `kill %1`. Its command, in a
/// session of its own whenever it does not inherit the caller's standard input,
/// would then run on unsupervised: never stopped by
/// [`stop_with_caller`](crate::CageBuilder::stop_with_caller), and its outcome
/// never reported.
///
/// The library itself never signals this process to make it act. A termination
/// request, a request to end the sandbox, and the caller's exit reach it over
/// the control socket, and a kill goes to the command through the command's
/// pidfd. Only the teardown of a launch being given up on ends it, with
/// `SIGKILL`, which no disposition stops.
///
/// The signals the kernel raises on a fault, `SIGSEGV`, `SIGBUS`, `SIGILL`,
/// `SIGFPE`, `SIGTRAP` and `SIGSYS`, are ignored with the rest. Without a PID
/// namespace the sandbox's processes run as this process's own user in its PID
/// namespace, and each of those, sent by one of them, would end this copy of
/// the caller's address space with a core dump, written where the dumping
/// process's root and working directory say, which the pivot may have made
/// the sandbox's. A fault this process raises itself is still delivered: the
/// kernel resets an ignored or blocked fault's disposition to the default as
/// it delivers it. `SIGABRT` comes from `abort`, which nothing here calls.
/// `SIGKILL` and `SIGSTOP` take no disposition, so another process can still
/// end this one, or stop it until a kill or a termination through the handle
/// continues it.
///
/// Ignored only here, after the command was forked, because an ignored
/// disposition survives `execve` and the command must start with every one at
/// its default. The launch stage has kept them blocked since its own fork, so
/// one that arrived meanwhile is pending, and ignoring it discards it: there is
/// no moment at which one reaches this process at the default.
pub(super) fn ignore_outside_signals() -> Result<(), Errno> {
    for signal in every_signal() {
        if signal == Signal::KILL || signal == Signal::STOP || signal == Signal::CHILD {
            continue;
        }
        match sys::set_disposition(signal, Disposition::Ignore) {
            // Numbers the kernel reserves are skipped, as the reset skips them.
            Ok(()) | Err(Errno::INVAL) => {}
            Err(errno) => return Err(errno),
        }
    }
    // Every signal unblocked here was just ignored or keeps its default.
    replace_mask(&SUPERVISOR_MASK)
}

/// Empties the signal mask of the command, once [`withhold_image`] has made
/// it not dumpable.
///
/// [`sys::fork`] leaves every signal blocked in the child process. The
/// dispositions it inherited are its parent process's, which
/// [`reset_signals`] put back to the default and which nothing has set since,
/// so unblocking runs nothing: the command starts with the empty mask a
/// process ordinarily has.
fn unblock_signals() -> Result<(), Errno> {
    replace_mask(&SigSet::empty())
}

/// Makes the command's process not dumpable, then unblocks its signals: the
/// step between its last identity-map write and its hardening.
///
/// Until its `execve` the process is a copy of the caller's address space,
/// whatever the caller held in it. Any process running as the same user that
/// can name it may signal it, a process of the sandbox among them where it is
/// in the sandbox's PID namespace, as a further command is, or shares the
/// caller's. A signal whose default action dumps core, `SIGQUIT` or `SIGSEGV`
/// for one, would have the kernel write that copy where the core pattern says:
/// a file in the process's working directory or under its root, a container's
/// own by then, or a handler that forwards it into the process's root.
/// The process therefore keeps every signal blocked from its fork, and once it
/// is not dumpable the kernel dumps nothing, so a signal that arrived
/// meanwhile acts on its default as it is unblocked, and dumps nothing. The
/// `execve` makes the process dumpable again, as the command's own image.
///
/// Not dumpable any earlier, because the kernel gives such a process's
/// `/proc/<pid>` files to root of the caller's user namespace, and the
/// command's identity-map files are among them: neither the command writing
/// its own nested map nor the sandbox's root writing it could then write it.
///
/// What remains is a stop: `SIGSTOP` takes no mask, and a process of the
/// sandbox can still hold the command short of its exec, and the launch
/// waiting for it.
pub(super) fn withhold_image() -> Result<(), Failure> {
    process::set_dumpable_behavior(process::DumpableBehavior::NotDumpable)
        .map_err(|errno| (SetupStep::SetNotDumpable, errno, 0))?;
    unblock_signals().map_err(|errno| (SetupStep::ResetSignals, errno, 0))
}

/// Makes a launch stage that supervises from outside, and holds nothing a
/// further command joins, not dumpable, once its command is forked.
///
/// The stage is a copy of the caller's address space for as long as it
/// supervises, and the command's processes can name it, as a further
/// command's processes can without a PID namespace and a restriction's always
/// can. [`ignore_outside_signals`] keeps a signal from making it dump; not
/// dumpable, a fault of its own dumps nothing either, and no process without
/// `CAP_SYS_PTRACE` reads it. Only after the fork, since the command inherits
/// the state and its identity maps are still to be written.
///
/// The launch stage of a container's first command without a PID namespace,
/// and the init of one with a PID namespace, stay dumpable: each holds the
/// sandbox's namespaces, and the kernel lets a further command's launch stage
/// join them through its pidfd, and a caller open them under `/proc/<pid>/ns`,
/// only while it is. Neither is exposed by it. That launch stage ignores every
/// signal that dumps, the init receives from inside its namespace no signal it
/// has no handler for, and it has none, and a command, in a user namespace of
/// its own below theirs, holds no capability over either to trace it.
pub(super) fn withhold_stage() -> Result<(), Errno> {
    process::set_dumpable_behavior(process::DumpableBehavior::NotDumpable)
}

/// Replaces the signal mask of this process, every disposition of which is the
/// default or ignored: it was freshly forked from a process whose dispositions
/// [`reset_signals`] put back to the default.
pub(in crate::mechanism::postfork) fn replace_mask(mask: &SigSet) -> Result<(), Errno> {
    // SAFETY: no disposition here names a handler, so unblocking runs none;
    // the process is single-threaded.
    unsafe { sys::sigprocmask(How::SetMask, Some(mask)) }.map(|_| ())
}

/// Opens the descriptor a supervisor reads its children's `SIGCHLD` from.
///
/// The kernel sends `SIGCHLD` to a parent whenever a child exits, stops, or
/// continues, and when a tracer lets go of a child's exit that it was holding.
/// Read from a descriptor in the supervisor's poll, it wakes the supervisor for
/// each of them, including an orphan's exit once the orphan is the init's.
/// [`SUPERVISOR_MASK`] keeps it blocked from before the command is forked, so
/// one sent before the descriptor exists waits for it.
pub(super) fn watch_children() -> Result<OwnedFd, Errno> {
    sys::signalfd(&SUPERVISOR_MASK)
}

/// Reads every record a signal descriptor holds, without waiting for one.
///
/// Reading dequeues the signal, so a descriptor drained before the waits it
/// woke the supervisor for becomes readable again for any change after them.
pub(super) fn drain_signals(signals: BorrowedFd<'_>) {
    let mut record = [0u8; sys::SIGINFO_LEN];
    while matches!(rustix::io::read(signals, &mut record), Ok(read) if read > 0) {}
}

/// Ignores `SIGPIPE`, so a write to a channel whose reader is gone fails with
/// `EPIPE` rather than terminating the process.
///
/// [`reset_signals`] puts every disposition back to the default, which for
/// `SIGPIPE` is termination. A process that keeps writing to the caller after
/// that — the supervisor with its status record, and each helper child with its
/// frame stream or outcome record — needs the errno instead: its write paths are
/// written to observe a failed write, report what they can, and end on their own
/// terms. Restored here rather than left out of the scrub, so the window between
/// the two carries no inherited disposition at all.
pub(super) fn ignore_sigpipe() -> Result<(), Errno> {
    sys::set_disposition(Signal::PIPE, Disposition::Ignore)
}

/// Resets every signal disposition to the default, then replaces the signal
/// mask with `blocked`.
///
/// The order matters. A fork carries the caller's handlers into the child
/// process, and [`sys::fork`] hands it a mask that blocks every signal so that
/// none of them can run before this call. Changing the mask first would open a
/// window in which a *newly delivered* signal — a process-group signal, a
/// terminal's `SIGWINCH`, an inherited interval timer — runs one of those
/// handlers inside a process that must not allocate, take a lock, or panic.
/// Resetting the dispositions first leaves nothing to run when the mask comes
/// off.
pub(in crate::mechanism) fn reset_signals(blocked: &SigSet) -> Result<(), Errno> {
    for signal in every_signal() {
        if signal == Signal::KILL || signal == Signal::STOP {
            continue;
        }
        match sys::set_disposition(signal, Disposition::Default) {
            Ok(()) => {}
            // Numbers the kernel reserves are skipped, not errors.
            Err(Errno::INVAL) => {}
            Err(errno) => return Err(errno),
        }
    }
    // SAFETY: replacing the whole mask neither unblocks a signal mid-handler
    // nor races other threads; this process is single-threaded and freshly
    // forked, and after the loop above has no inherited handler to run.
    unsafe { sys::sigprocmask(How::SetMask, Some(blocked)) }?;
    Ok(())
}

/// Every signal number from 1 to 64, the kernel's range on every architecture
/// the build admits, for the two loops that set every disposition after a fork:
/// [`reset_signals`] and [`ignore_outside_signals`].
///
/// rustix asks that a number a libc reserves for itself, such as the ones
/// glibc keeps for its threads and timers, not be used to alter a handler, so
/// that the libc's own use of the signal is not disturbed. That use belongs to
/// a process with a libc running in it, and none runs here: each of these
/// processes is a single-threaded copy of the caller that makes raw syscalls
/// only and ends in `execve` or `exit_group`. A command it executes starts its
/// own libc against the dispositions `execve` leaves, the defaults the reset
/// put back.
fn every_signal() -> impl Iterator<Item = Signal> {
    (1..=64).map(|number| {
        // SAFETY: the number is non-zero and within the kernel's signal range
        // on every architecture the build admits. One a libc reserves alters a
        // disposition only in a process no libc runs in, as stated above.
        unsafe { Signal::from_raw_unchecked(number) }
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use rustix::fs;
    use rustix::pipe::PipeFlags;
    use rustix::thread::UnshareFlags;

    use super::*;
    use crate::mechanism::postfork::child::userns::{
        HOST_PROCFS, MapDuty, MapFailure, MapStep, enter_mapped_namespace,
    };

    #[test]
    fn the_command_is_withheld_once_its_map_is_written_and_not_before() {
        if !ferroday_cage_testkit::require::not_root(
            "root owns its processes' /proc files dumpable or not",
        ) {
            return;
        }
        let (uid_line, gid_line) = crate::idmap::single_identity_lines();
        let duty = || MapDuty::Write {
            procfs: HOST_PROCFS,
            uid_line: &uid_line,
            gid_line: &gid_line,
        };

        // As the command: its map written, then withheld with every signal
        // blocked until then, and held there for the parent to look at.
        let (ready, ready_end) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let (hold_end, hold) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        // SAFETY: the child makes raw syscalls only, through rustix, `sys` and
        // the shared map sequence, and ends in `exit_group`.
        let child = match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            sys::PidfdFork::Child => sys::in_child(|| {
                let keep = [ready_end.as_raw_fd(), hold_end.as_raw_fd()];
                if enter_mapped_namespace(&keep, UnshareFlags::empty(), duty(), None).is_err() {
                    sys::exit_group(1)
                }
                // SAFETY: blocking signals runs nothing.
                if unsafe { sys::sigprocmask(How::SetMask, Some(&SigSet::all())) }.is_err()
                    || withhold_image().is_err()
                    || rustix::io::write(&ready_end, b"R").is_err()
                {
                    sys::exit_group(2)
                }
                let mut byte = [0u8; 1];
                let _ = rustix::io::read(&hold_end, &mut byte);
                sys::exit_group(0)
            }),
            sys::PidfdFork::ParentOf(child) => child,
        };
        drop((ready_end, hold_end));
        let mut byte = [0u8; 1];
        if rustix::io::read(&ready, &mut byte) != Ok(1) {
            let _ = child.reap();
            ferroday_cage_testkit::require::USERNS
                .skip("a forked child could not enter a user namespace of its own");
            return;
        }
        let pid = child.pid().as_raw_nonzero().get();
        let owner = fs::stat(format!("/proc/{pid}/environ"))
            .expect("the child's environment is there to stat")
            .st_uid;
        let status =
            std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the status reads");
        drop(hold);
        assert_eq!(child.reap(), Ok(Some(0)));
        assert_eq!(owner, 0, "the withheld command's /proc files are root's");
        assert_eq!(
            ferroday_cage_testkit::process::status_field(&status, "SigBlk"),
            Some("0000000000000000"),
            "the withheld command blocks no signal"
        );

        // Withheld first, the map can no longer be written: why the command
        // waits for it.
        // SAFETY: as above.
        match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            sys::PidfdFork::Child => sys::in_child(|| {
                if withhold_image().is_err() {
                    sys::exit_group(2)
                }
                match enter_mapped_namespace(&[], UnshareFlags::empty(), duty(), None) {
                    Err(MapFailure::Step(MapStep::DenySetgroups, Errno::ACCESS)) => {
                        sys::exit_group(0)
                    }
                    _ => sys::exit_group(1),
                }
            }),
            sys::PidfdFork::ParentOf(child) => assert_eq!(
                child.reap(),
                Ok(Some(0)),
                "1: the map was written, or failed another way; 2: the process could not be \
                 withheld"
            ),
        }
    }
}
