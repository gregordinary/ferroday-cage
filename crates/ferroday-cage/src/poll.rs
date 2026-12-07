//! The `poll` discipline: how a loop states its timeout, from a duration or a
//! deadline, and how it stops watching a channel it is finished with.
//!
//! Both answers are subtle enough to be worth stating once. The running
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

#[cfg(feature = "netstack")]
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

/// What stops a pump: an eventfd the pump polls, which its handle writes to.
///
/// The signal is a write rather than the close of the handle's descriptor. A
/// fork copies the caller's whole descriptor table, so a process the caller
/// forks while the stack runs holds a copy of the handle's descriptor: another
/// launch's stage until it sweeps its inherited descriptors, a child of the
/// caller's own until it executes. A close reaches the pump only once every
/// copy has closed, and a stop, or a dropped handle, would wait on the pump for
/// that long. A write reaches it at once. Unlike a write to a pipe whose reader
/// has gone, a write to an eventfd raises no `SIGPIPE` where the pump has
/// already exited on its own.
#[cfg(feature = "netstack")]
#[derive(Debug)]
pub(crate) struct Stop(OwnedFd);

#[cfg(feature = "netstack")]
impl Stop {
    /// A stop, and the descriptor the pump it stops polls.
    pub(crate) fn new() -> std::io::Result<(Stop, OwnedFd)> {
        let flags = rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK;
        let stop = rustix::event::eventfd(0, flags)?;
        let polled = rustix::io::fcntl_dupfd_cloexec(&stop, 0)?;
        Ok((Stop(stop), polled))
    }

    /// Tells the pump to stop. Telling it again, or once it has exited, does
    /// nothing more.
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
