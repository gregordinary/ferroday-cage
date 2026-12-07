//! The `poll` discipline: how a loop states its timeout, from a duration or a
//! deadline, how it stops watching a channel it is finished with, and how
//! another thread tells it to stop.
//!
//! Each answer is subtle enough to be worth stating once. The running
//! handle's pump, the supervisor loop, the network stack's pump, and the
//! terminal relay each block in `poll` with a deadline and each retire channels
//! as they close.
//!
//! # A retired channel leaves the polled slice
//!
//! A loop that has finished with a channel stops watching it by not passing
//! it to `poll` at all. `poll` reports `POLLHUP`, `POLLERR`, and `POLLNVAL`
//! whatever events were requested, so a slot left in the slice with no events
//! asked of it is not quiet. On a closed or hung-up descriptor it is ready on
//! every pass, and the loop spins at full CPU without ever blocking.
//!
//! Substituting another descriptor in the retired slot fails the same way
//! unless that descriptor can never hang up, which is a property of its kind
//! rather than of who holds it. A pidfd is the trap here: the loop holds it
//! for its whole life and it stays valid, yet it reports `POLLHUP` once its
//! process has been reaped. So no slot holds a placeholder. The running
//! handle's pump gathers its live channels to the front of a fixed array and
//! polls only those. The supervisor loop has one retiring channel, the control
//! socket, and the terminal relay one, the caller's input; each sits at one end
//! of its array, so retiring it shortens the slice.
//!
//! # A stop is a write
//!
//! A thread that polls until its owner tells it to stop polls the descriptor
//! a [`Stop`] writes to. The network stack's pump stops on one, and so does
//! the thread that watches for `SIGINT` while an
//! [`Interrupt`](crate::provision::Interrupt) is held. Closing a descriptor is
//! no stop, since a forked copy of it outlives the close ([`Stop`]).

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::event::Timespec;

/// Converts a remaining duration into a `poll` timeout.
///
/// `Duration` counts seconds as a `u64` and `Timespec` as an `i64`, so a
/// duration beyond the `i64` range has no faithful timeout. It saturates to the
/// longest one expressible rather than wrapping: a caller that asks to wait
/// roughly three hundred billion years is asking to wait indefinitely, and
/// answering with a short — or negative — timeout would turn that into a busy
/// loop.
///
/// Arithmetic alone, so the supervisor computes its interval with it after a
/// fork.
pub(crate) fn timeout(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// The `poll` timeout that ends at `deadline`: the time left until it, and
/// zero once it has passed, so a poll with it reports what is ready without
/// blocking.
///
/// A loop that must stop at its deadline reads a poll that timed out as the
/// deadline passing, rather than asking the clock again.
pub(crate) fn until(deadline: Instant) -> Timespec {
    timeout(deadline.saturating_duration_since(Instant::now()))
}

/// What tells a thread that polls in a loop to stop: an eventfd the thread
/// polls, which its owner writes to.
///
/// The signal is a write rather than the close of the owner's descriptor. A
/// fork copies the caller's whole descriptor table, so a process the caller
/// forks while the thread runs holds a copy of the owner's descriptor: another
/// launch's stage until it sweeps its inherited descriptors, a child of the
/// caller's own until it executes. A close reaches the thread only once every
/// copy has closed, and an owner that joins the thread would wait on it for
/// that long. A write reaches it at once. Unlike a write to a pipe whose reader
/// has gone, a write to an eventfd raises no `SIGPIPE` where the thread has
/// already exited on its own.
#[derive(Debug)]
pub(crate) struct Stop(OwnedFd);

impl Stop {
    /// A stop, and the descriptor the thread it stops polls.
    pub(crate) fn new() -> std::io::Result<(Stop, OwnedFd)> {
        let flags = rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK;
        let stop = rustix::event::eventfd(0, flags)?;
        let polled = rustix::io::fcntl_dupfd_cloexec(&stop, 0)?;
        Ok((Stop(stop), polled))
    }

    /// Tells the thread to stop. Telling it again, or once it has exited,
    /// does nothing more.
    pub(crate) fn send(&self) {
        // The counter the write adds to would take some 2^64 sends to fill,
        // which is the one way the write can fail.
        let _ = rustix::io::write(&self.0, &1u64.to_ne_bytes());
    }

    /// A copy of the descriptor this writes to, such as a process forked
    /// while it lives holds.
    #[cfg(test)]
    pub(crate) fn duplicate(&self) -> std::io::Result<OwnedFd> {
        self.0.try_clone()
    }
}

/// A stop that drops sends, so an owner that is dropped early, on an error,
/// still stops its thread, as the close of a pipe's write end would. An owner
/// that joins the thread in a `Drop` of its own sends first all the same,
/// since its fields drop only after that `Drop` returns.
impl Drop for Stop {
    fn drop(&mut self) {
        self.send();
    }
}

#[cfg(test)]
mod tests {
    use rustix::event::{PollFd, PollFlags};

    use super::*;

    /// Whether `polled` is readable, without waiting for it.
    fn woken(polled: &OwnedFd) -> bool {
        let mut fds = [PollFd::new(polled, PollFlags::IN)];
        rustix::event::poll(&mut fds, Some(&timeout(Duration::ZERO))).expect("poll") == 1
    }

    #[test]
    fn a_stop_wakes_its_thread_when_sent_and_when_dropped() {
        let (stop, polled) = Stop::new().expect("an eventfd");
        assert!(!woken(&polled), "a new stop woke its thread");
        stop.send();
        assert!(woken(&polled), "a sent stop did not wake its thread");

        let (stop, polled) = Stop::new().expect("an eventfd");
        drop(stop);
        assert!(woken(&polled), "a dropped stop did not wake its thread");
    }
}
