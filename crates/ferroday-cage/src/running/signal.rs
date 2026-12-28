//! Ending, signalling and pausing a running sandbox, through its handle or a
//! kill handle apart from it.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex};

use rustix::io::Errno;
use rustix::net::SendFlags;
use rustix::process;
use rustix::process::Signal;

use super::Running;
use crate::cgroup::Cgroup;
use crate::error::{ConfigError, Error};
use crate::mechanism::frame::retry_on_intr;
use crate::mechanism::{self, CONTROL_KILLED, CONTROL_SIGNAL, CONTROL_TERMINATE};

/// Signalling the command, and the handle that does so from any thread.
impl<'obs> Running<'obs> {
    /// Requests graceful termination: SIGTERM to the command.
    ///
    /// The signal is deliverable and trappable, docker-stop style; a
    /// command may clean up and exit, or may ignore it. Follow with a
    /// deadline and [`kill`](Self::kill) for a bounded stop. Requesting
    /// termination of a sandbox that has already exited is not an error.
    pub fn terminate(&mut self) -> Result<(), Error> {
        send_terminate(&self.control, self.stage())
    }

    /// Delivers `signal` to the command, as [`terminate`](Self::terminate)
    /// delivers `SIGTERM`.
    ///
    /// `signal` is a signal's number, as [`ExitStatus::signal`] reports one,
    /// and one of the signals the kernel names: `SIGINT` is 2, `SIGHUP` 1. A
    /// real-time signal is refused, since a libc keeps some of them for its own
    /// use and which ones differs between libcs.
    ///
    /// The signal reaches the command's process alone, not the processes it
    /// started, as a termination does. It travels through the sandbox's
    /// supervisor, since a PID namespace's init receives from outside the
    /// namespace only the signals it handles. For a sandbox started with no
    /// command of its own, by [`Cage::start`](crate::Cage::start), every process
    /// of the sandbox is sent it, and the sandbox holds once they are gone,
    /// where a termination would end it. Signaling a sandbox that has already
    /// exited is not an error.
    ///
    /// # Errors
    ///
    /// [`Error::Signal`] where `signal` names none of the signals the kernel
    /// names, with `EINVAL` beneath it, or where the request cannot be sent.
    ///
    /// [`ExitStatus::signal`]: crate::status::ExitStatus::signal
    pub fn signal(&mut self, signal: i32) -> Result<(), Error> {
        send_signal(&self.control, self.stage(), signal)
    }

    /// Kills the sandbox: SIGKILL to the supervisor.
    ///
    /// With a PID namespace this kills its init, and the kernel then kills
    /// every process in the namespace — nothing survives. Without one, only
    /// the command process itself is killed, and descendants it spawned are
    /// beyond the library's reach unless the sandbox has a cgroup of its own:
    /// the kill then also writes the cgroup's `cgroup.kill` (Linux 5.14),
    /// which ends every process of its tree. It does so once the outcome is
    /// known too, so a kill after a wait has returned ends what the command
    /// left behind, and the last handle to drop then removes the cgroup, as
    /// stated above.
    ///
    /// The kill is delivered through a pidfd and cannot hit a recycled pid.
    /// Killing a sandbox that has already exited is not an error. After a
    /// kill, [`wait`](Self::wait) still pumps the output produced before
    /// the kill and then reports the outcome. Without a PID namespace the
    /// launch stage collects that outcome from outside the command, which runs
    /// as the stage's own user and can stop it, so a kill, and a
    /// [`terminate`](Self::terminate), continue the stage as well. A
    /// descendant the kill leaves running can stop the stage again, so there
    /// the wait after a kill is bounded only with a cgroup, whose kill ends
    /// the descendants, or under Landlock's signal scope.
    ///
    /// A process that traces the command, as a debugger does, holds its exit:
    /// the command is gone, and nothing can collect how it ended until the
    /// tracer lets go. A PID namespace's init ends its first command's tracer
    /// with the rest of the namespace. A further command's tracer can be a
    /// process of the sandbox, and without a PID namespace any process of the
    /// calling user's, and there the wait lasts until the tracer lets go or
    /// until a kill. The kill ends it, whether the command exited before the
    /// kill or by it, and the outcome is the killed one.
    ///
    /// The killed outcome is reported as `signaled(SIGKILL)` once the signal
    /// is delivered. A signal that failed reports nothing, and nor does one
    /// that found the supervisor already exited, unless the launch stage has
    /// yet to report how, so neither can make a supervisor that died some
    /// other way read as killed. A
    /// [`KillHandle`] killing from another thread while this handle waits is
    /// reported the same way: the wait reads whether a kill was delivered only
    /// once any kill in flight has been recorded, so it cannot see the death
    /// the kill caused and take it for a lost supervisor.
    pub fn kill(&mut self) -> Result<(), Error> {
        send_kill(
            &self.pidfd,
            &self.control,
            self.stage(),
            &self.kill_sent,
            self.cgroup.as_deref(),
        )
    }

    /// Pauses the sandbox: stops every process of it where it stands, and
    /// returns once all of them have stopped.
    ///
    /// A paused sandbox takes no processor time and keeps its memory, its files
    /// and its connections, until a [`resume`](Self::resume). Nothing in it can
    /// see the pause coming, refuse it or lift it. It stops through its cgroup's
    /// `cgroup.freeze`, so the sandbox needs a cgroup of its own, from
    /// [`cgroup_parent`](crate::CageBuilder::cgroup_parent). Pausing a sandbox
    /// that is paused, or that has already exited, is not an error.
    ///
    /// On a further command's handle, from [`exec`](Self::exec), this pauses that
    /// command and what it started, and the rest of the sandbox runs on. Such a
    /// command resumes only once neither it nor the sandbox is paused.
    ///
    /// # What a pause holds up
    ///
    /// The sandbox's supervisor runs in its cgroup and stops with it, so what
    /// goes through the supervisor waits for the resume:
    ///
    /// - A [`terminate`](Self::terminate) or a [`signal`](Self::signal) is
    ///   delivered then. A further command's supervisor runs outside the
    ///   sandbox's cgroup, so one sent through that command's handle reaches it
    ///   while it is paused: a signal the command does not handle, `SIGTERM` for
    ///   one, ends it at once, and it acts on one it handles after the resume.
    /// - A caller that dies does not end a paused sandbox it asked to
    ///   [stop with it](crate::CageBuilder::stop_with_caller) until something
    ///   writes `0` to the cgroup's `cgroup.freeze`. The drop of the handles does
    ///   end it, since that kills it.
    ///
    /// A [`kill`](Self::kill) does not wait: it ends a paused sandbox at once. A
    /// paused sandbox's last handle to drop resumes it, where the drop does not
    /// end it, since nothing else could. A further command is refused with
    /// [`Error::SandboxPaused`].
    ///
    /// Time passes meanwhile. A deadline the command or the caller set runs on,
    /// and a peer can give up on a connection. A system call the pause
    /// interrupts goes on after it, except the few that a stop always
    /// interrupts: `epoll_wait`, for one, returns `EINTR`, as it does after
    /// `SIGSTOP` and `SIGCONT`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::PauseWithoutCgroup`] where the sandbox has no cgroup of its
    /// own, and [`Error::Pause`] where it could not be stopped. A process waiting
    /// on an unresponsive filesystem cannot stop until its wait ends: the pause
    /// gives it five seconds, and is then undone and fails with `ETIMEDOUT`. The
    /// sandbox runs on after either. Should undoing the pause fail too, the
    /// error is that failure's, and the sandbox stays paused until a
    /// [`resume`](Self::resume).
    pub fn pause(&mut self) -> Result<(), Error> {
        pause(self.cgroup.as_deref())
    }

    /// Resumes a sandbox that a [`pause`](Self::pause) stopped: every process of
    /// it runs on from where it stood. Resuming a sandbox that is not paused, or
    /// that has already exited, is not an error.
    ///
    /// # Errors
    ///
    /// [`ConfigError::PauseWithoutCgroup`] where the sandbox has no cgroup of its
    /// own, and [`Error::Resume`] where the write that resumes it failed.
    pub fn resume(&mut self) -> Result<(), Error> {
        resume(self.cgroup.as_deref())
    }

    /// The pidfd of the launch stage that supervises the command from outside
    /// it, where one does; see [`resume_stage`].
    fn stage(&self) -> Option<BorrowedFd<'_>> {
        self.reap.as_ref().map(mechanism::Forked::pidfd)
    }

    /// Returns a handle that can terminate, kill or pause the sandbox from
    /// another thread, while this handle blocks in a wait.
    ///
    /// # Errors
    ///
    /// [`Error::KillHandle`] where the handle's descriptors cannot be
    /// duplicated, typically because the process has run out of them.
    pub fn kill_handle(&self) -> Result<KillHandle, Error> {
        let duplicate = |fd: BorrowedFd<'_>| {
            fd.try_clone_to_owned()
                .map_err(|source| Error::KillHandle { source })
        };
        Ok(KillHandle {
            pidfd: duplicate(self.pidfd.as_fd())?,
            stage: self.stage().map(duplicate).transpose()?,
            control: duplicate(self.control.as_fd())?,
            kill_sent: Arc::clone(&self.kill_sent),
            cgroup: self.cgroup.clone(),
        })
    }
}

/// A detached signaling handle for a running sandbox.
///
/// Obtained from [`Running::kill_handle`]; owns duplicated channel ends, so
/// it works from any thread — typically a watchdog killing the sandbox
/// while another thread blocks in [`Running::wait`]. As long as it exists
/// it holds the [`stop_with_caller`] tie alongside the `Running`.
///
/// It shares the sandbox's cgroup, where the launch has one, with the
/// `Running`. Its [`kill`](Self::kill) ends the cgroup's tree as
/// [`Running::kill`] does, before the outcome or after it, and whichever of
/// the handles drops last removes the cgroup, waiting up to five seconds for a
/// killed tree to empty first; [`Running`] states when the cgroup goes.
///
/// [`stop_with_caller`]: crate::CageBuilder::stop_with_caller
#[derive(Debug)]
pub struct KillHandle {
    pidfd: OwnedFd,
    /// The launch stage, where it is the supervisor outside the command's
    /// process, as without a PID namespace; see [`resume_stage`].
    stage: Option<OwnedFd>,
    control: OwnedFd,
    kill_sent: Arc<KillRecord>,
    /// The sandbox's cgroup, shared with the [`Running`] and every other kill
    /// handle of it.
    cgroup: Option<Arc<Cgroup>>,
}

impl KillHandle {
    /// Requests graceful termination: SIGTERM to the command. See
    /// [`Running::terminate`].
    pub fn terminate(&self) -> Result<(), Error> {
        send_terminate(&self.control, self.stage.as_ref().map(AsFd::as_fd))
    }

    /// Delivers a signal to the command. See [`Running::signal`].
    ///
    /// # Errors
    ///
    /// As [`Running::signal`].
    pub fn signal(&self, signal: i32) -> Result<(), Error> {
        send_signal(&self.control, self.stage.as_ref().map(AsFd::as_fd), signal)
    }

    /// Kills the sandbox: SIGKILL to the supervisor. See [`Running::kill`],
    /// including how a wait on another thread reports it.
    pub fn kill(&self) -> Result<(), Error> {
        send_kill(
            &self.pidfd,
            &self.control,
            self.stage.as_ref().map(AsFd::as_fd),
            &self.kill_sent,
            self.cgroup.as_deref(),
        )
    }

    /// Pauses the sandbox. See [`Running::pause`].
    ///
    /// # Errors
    ///
    /// As [`Running::pause`].
    pub fn pause(&self) -> Result<(), Error> {
        pause(self.cgroup.as_deref())
    }

    /// Resumes a paused sandbox. See [`Running::resume`].
    ///
    /// # Errors
    ///
    /// As [`Running::resume`].
    pub fn resume(&self) -> Result<(), Error> {
        resume(self.cgroup.as_deref())
    }
}

/// Stops every process of the sandbox's cgroup.
fn pause(cgroup: Option<&Cgroup>) -> Result<(), Error> {
    cgroup
        .ok_or(ConfigError::PauseWithoutCgroup)?
        .pause()
        .map_err(|errno| Error::Pause {
            source: errno.into(),
        })
}

/// Lets every process of the sandbox's paused cgroup run on.
fn resume(cgroup: Option<&Cgroup>) -> Result<(), Error> {
    cgroup
        .ok_or(ConfigError::PauseWithoutCgroup)?
        .resume()
        .map_err(|errno| Error::Resume {
            source: errno.into(),
        })
}

/// Sends the termination request.
fn send_terminate(control: &OwnedFd, stage: Option<BorrowedFd<'_>>) -> Result<(), Error> {
    resume_stage(stage);
    send_control(control, &[CONTROL_TERMINATE])
}

/// Sends the request that delivers `signal` to the command, refusing a number
/// that names none of the signals the kernel names with `EINVAL`, as `kill`
/// refuses one it does not know.
fn send_signal(control: &OwnedFd, stage: Option<BorrowedFd<'_>>, signal: i32) -> Result<(), Error> {
    let number = Signal::from_named_raw(signal)
        .and_then(|signal| u8::try_from(signal.as_raw()).ok())
        .ok_or_else(|| signal_error(Errno::INVAL))?;
    resume_stage(stage);
    send_control(control, &[CONTROL_SIGNAL, number])
}

/// Sends one request on the control socket. A sandbox that already exited
/// took its socket end with it, which is not an error.
///
/// The send waits where a supervisor that has yet to read leaves the socket
/// full, and a signal can interrupt the wait.
fn send_control(control: &OwnedFd, request: &[u8]) -> Result<(), Error> {
    match retry_on_intr!(rustix::net::send(control, request, SendFlags::NOSIGNAL)) {
        Ok(_) => Ok(()),
        Err(Errno::PIPE | Errno::CONNRESET | Errno::NOTCONN) => Ok(()),
        Err(errno) => Err(signal_error(errno)),
    }
}

/// Kills the supervisor through its pidfd, and every process of the sandbox's
/// cgroup through `cgroup.kill` where the launch has one.
///
/// A supervisor that already exited is not an error. The kill flag is raised
/// only once the signal is known delivered to a supervisor that had not
/// exited, or with a launch stage still to report an exit, so neither a failure
/// nor a supervisor that ended some other way fabricates a killed outcome. The
/// cgroup reaches what the supervisor's death does not: without a PID
/// namespace, the descendants that left the command's process tree, whether the
/// outcome is known yet or not.
///
/// The launch stage, where it supervises the command from outside it, is told
/// of the kill last, with [`CONTROL_KILLED`]. A tracer can hold the command's
/// exit from it, and it then ends without the outcome rather than wait for the
/// tracer. It is told without waiting for room on its socket, which only
/// requests it has not read can fill: the kill itself is delivered either way.
fn send_kill(
    pidfd: &OwnedFd,
    control: &OwnedFd,
    stage: Option<BorrowedFd<'_>>,
    kill_sent: &KillRecord,
    cgroup: Option<&Cgroup>,
) -> Result<(), Error> {
    kill_sent.send(pidfd, stage).map_err(signal_error)?;
    resume_stage(stage);
    let killed = cgroup.map_or(Ok(()), Cgroup::kill).map_err(signal_error);
    if stage.is_some() {
        let _ = retry_on_intr!(rustix::net::send(
            control,
            &[CONTROL_KILLED],
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT
        ));
    }
    killed
}

/// Continues the launch stage, where it supervises the command from outside
/// it, so it collects the command's outcome and reports it.
///
/// Without a PID namespace the command runs as the stage's own user, so it can
/// stop the stage, as `kill -STOP $PPID` does. A stopped stage forwards no
/// termination and reports no outcome, and a wait after a kill would never
/// end. A `SIGCONT` continues it, and the stage still reports what the command
/// used. It is not a bound: the command's descendants survive the kill unless
/// the sandbox's cgroup ends them, and any of them can stop the stage again.
/// Only the cgroup's kill, which ends the stage too, or Landlock's signal
/// scope, which keeps the sandbox's processes from signaling it, bounds the
/// wait that follows. A stage already gone is no matter, and nor is a failure:
/// the kill's own delivery is what is reported.
fn resume_stage(stage: Option<BorrowedFd<'_>>) {
    if let Some(stage) = stage {
        let _ = process::pidfd_send_signal(stage, Signal::CONT);
    }
}

/// Whether a SIGKILL this library sent the supervisor was delivered, shared by
/// a [`Running`] and every [`KillHandle`] of it.
///
/// The signal and its record are one step: [`send`](Self::send) holds the lock
/// from before the signal until the delivery is recorded, and
/// [`delivered`](Self::delivered) reads through the same lock. A waiter that
/// has seen the supervisor die therefore waits out a kill another thread has
/// in flight, and is never told that no kill was sent about a death that kill
/// caused. A signal that failed records nothing, and nor does one sent to a
/// supervisor that had already exited, so neither can make a supervisor that
/// died some other way read as killed.
///
/// One exit is not the last word: that of a command a launch stage supervises
/// from outside, while the stage has still to report it. A tracer may be
/// holding it, and the stage, told of the kill, then ends without a record. So
/// a kill sent then is recorded, and stands for the outcome only if the stage
/// reports none.
#[derive(Debug, Default)]
pub(super) struct KillRecord(Mutex<bool>);

impl KillRecord {
    /// Sends SIGKILL through `pidfd` and records it delivered. `stage` is the
    /// launch stage's pidfd, where it supervises that process from outside.
    ///
    /// A process that has already exited is no failure, and records nothing
    /// unless its stage is still there to report it: the kill ended nothing, so
    /// the outcome is what the process reported before it exited, or a lost
    /// supervisor where it reported none, as after the kernel's out-of-memory
    /// killer. Its exit is asked of the pidfd before the signal is sent,
    /// because a process that has exited and not been reaped still accepts a
    /// signal, and one reaped answers `ESRCH`.
    fn send(&self, pidfd: &OwnedFd, stage: Option<BorrowedFd<'_>>) -> Result<(), Errno> {
        let mut delivered = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if mechanism::has_exited(pidfd.as_fd()) {
            *delivered |= stage.is_some_and(mechanism::is_running);
            return Ok(());
        }
        match process::pidfd_send_signal(pidfd, Signal::KILL) {
            Ok(()) => {
                *delivered = true;
                Ok(())
            }
            Err(Errno::SRCH) => Ok(()),
            Err(errno) => Err(errno),
        }
    }

    /// Whether a kill was delivered, once any kill in flight is recorded.
    pub(super) fn delivered(&self) -> bool {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn signal_error(errno: Errno) -> Error {
    Error::Signal {
        source: errno.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::running::fixture::pidfd_of;

    #[test]
    fn a_request_a_signal_interrupts_is_still_sent() {
        use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType};

        let (control, supervisor) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("the control socket is made");
        // A supervisor that has not read what it was sent: the next request
        // waits for room.
        let mut unread = 0;
        while rustix::net::send(&control, &[CONTROL_TERMINATE], SendFlags::DONTWAIT).is_ok() {
            unread += 1;
        }
        let sent = mechanism::sys::interruption::interrupt(
            || send_control(&control, &[CONTROL_SIGNAL, 2]),
            || {
                let mut request = [0u8; 2];
                for _ in 0..unread {
                    rustix::net::recv(&supervisor, &mut request, RecvFlags::empty())
                        .expect("a request is read");
                }
            },
        );
        sent.expect("the request is sent");
        let mut request = [0u8; 2];
        let (_, len) = rustix::net::recv(&supervisor, &mut request, RecvFlags::DONTWAIT)
            .expect("the request arrived");
        assert_eq!(&request[..len], &[CONTROL_SIGNAL, 2]);
    }

    #[test]
    fn a_kill_is_recorded_only_where_it_reached_a_running_process() {
        use std::os::unix::process::ExitStatusExt;

        // Running: the kill is what ends it, and is recorded.
        let mut running = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process to kill");
        let record = KillRecord::default();
        record
            .send(&pidfd_of(&running), None)
            .expect("the kill is sent");
        assert!(record.delivered());
        let status = running.wait().expect("the process is reaped");
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));

        // Exited and not yet reaped: it still accepts a signal, which ends
        // nothing.
        let mut exited = std::process::Command::new("true")
            .spawn()
            .expect("a process that exits");
        let pidfd = pidfd_of(&exited);
        assert!(
            mechanism::exits_within(pidfd.as_fd(), Duration::from_secs(10)),
            "the process exits"
        );
        let record = KillRecord::default();
        record
            .send(&pidfd, None)
            .expect("a kill of an exited process is no failure");
        assert!(!record.delivered());
        // A stage that has exited as well has reported what it could.
        record
            .send(&pidfd, Some(pidfd.as_fd()))
            .expect("a kill of an exited process is no failure");
        assert!(!record.delivered());
        // One still running has not, and may be kept from it.
        let mut stage = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process that runs");
        let unreported = KillRecord::default();
        unreported
            .send(&pidfd, Some(pidfd_of(&stage).as_fd()))
            .expect("a kill of an exited process is no failure");
        assert!(unreported.delivered());
        stage.kill().expect("the stage is ended");
        stage.wait().expect("the stage is reaped");
        assert!(exited.wait().expect("the process is reaped").success());

        // Reaped: nothing is recorded either.
        let record = KillRecord::default();
        record
            .send(&pidfd, None)
            .expect("a kill of a reaped process is no failure");
        assert!(!record.delivered());
    }
}
