//! How `fcage` waits for the first of several descriptors to be ready, how
//! one of its threads wakes another that waits so, and how a listener whose
//! accept failed sits such a wait out.
//!
//! Every loop of `fcage`'s that polls waits through [`wait`], or through a
//! [`PollSet`] where what it watches changes from one wait to the next. The
//! library's `poll` module answers the same question for the library's own
//! loops. It is private to it, and `fcage` is a crate apart, so this is a
//! second answer, over the public API.
//!
//! A loop stops watching a descriptor it is finished with by leaving it out of
//! what it polls. `poll` reports a hangup whatever was asked, so a descriptor
//! whose peer has gone would otherwise be ready on every pass.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec};
use rustix::io::Errno;

/// Waits until one of `fds` is ready, or until `deadline`, where there is one.
/// One that has passed reports what is ready without waiting.
///
/// A signal that interrupts the wait ends it with nothing ready, as a deadline
/// does. Every caller waits in a loop, which asks again whatever is still to
/// be asked.
///
/// The library's `poll::timeout` saturates to the longest timeout there is.
/// Here a remainder a `Timespec` cannot hold is no timeout at all, which waits
/// for as long as anything could tell.
pub(crate) fn wait(fds: &mut [PollFd<'_>], deadline: Option<Instant>) -> Result<(), Errno> {
    let timeout = deadline
        .map(|at| at.saturating_duration_since(Instant::now()))
        .and_then(|left| Timespec::try_from(left).ok());
    match rustix::event::poll(fds, timeout.as_ref()) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(errno) => Err(errno),
    }
}

/// What one wait watches: descriptors, each under a slot `S` that says whose it
/// is, and the deadline that ends the wait.
///
/// Made for one wait and spent by it, since it borrows each descriptor, and
/// serving what is ready changes what holds them.
pub(crate) struct PollSet<'fd, S> {
    /// Whose each descriptor is, in the order of `fds`, and what the wait found
    /// of it.
    slots: Vec<(S, PollFlags)>,
    /// The descriptors.
    fds: Vec<PollFd<'fd>>,
    /// When the wait ends with nothing ready, where it does.
    deadline: Option<Instant>,
}

impl<'fd, S> PollSet<'fd, S> {
    /// An empty set, whose wait ends at `deadline` at the latest.
    pub(crate) fn until(deadline: Option<Instant>) -> PollSet<'fd, S> {
        PollSet {
            slots: Vec::new(),
            fds: Vec::new(),
            deadline,
        }
    }

    /// Watches `fd` for `interest`, under `slot`.
    pub(crate) fn watch(&mut self, slot: S, fd: &'fd impl AsFd, interest: PollFlags) {
        self.slots.push((slot, PollFlags::empty()));
        self.fds.push(PollFd::new(fd, interest));
    }

    /// Waits as [`wait`] does, and answers the slots that are ready, in the
    /// order they were given, each with what `poll` said of it.
    pub(crate) fn wait(mut self) -> Result<Vec<(S, PollFlags)>, Errno> {
        wait(&mut self.fds, self.deadline)?;
        for ((_, found), fd) in self.slots.iter_mut().zip(&self.fds) {
            *found = fd.revents();
        }
        self.slots.retain(|(_, found)| !found.is_empty());
        Ok(self.slots)
    }
}

/// What tells a thread that polls of something that happens once: an eventfd
/// the thread polls, readable from when it is [sent](Self::send).
///
/// It carries nothing but the wake. What the thread is woken for is there
/// before the wake is sent, and the thread stops watching a wake it has heard,
/// which nothing clears.
///
/// A second answer to the library's `poll::Wake`, which is private to it, and
/// `fcage` is a crate apart.
#[derive(Debug)]
pub(crate) struct Wake(OwnedFd);

impl Wake {
    /// A wake nothing has sent.
    pub(crate) fn new() -> io::Result<Wake> {
        let flags = EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK;
        Ok(Wake(rustix::event::eventfd(0, flags)?))
    }

    /// Wakes the thread. Sending it again does nothing more.
    pub(crate) fn send(&self) {
        // The count the write adds to would take some 2^64 sends to fill, and
        // a wake already standing serves where it is full.
        while rustix::io::write(&self.0, &1u64.to_ne_bytes()) == Err(Errno::INTR) {}
    }
}

impl AsFd for Wake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// How long a listener sits out of the poll after an accept failed for a reason
/// of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the thread until the host recovers.
/// The network stack's figure for a published port, which is private to the
/// library, so `fcage` states its own.
pub(crate) const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// What an accept came to, as [`Backoff::judge`] reads it.
#[derive(Debug)]
pub(crate) enum Accepted<T> {
    /// A connection.
    Taken(T),
    /// None this time: a signal came, or the connection went before it was
    /// taken. The next one is still there to ask for.
    Passed,
    /// None waits.
    Empty,
    /// The host refused it, and the listener sits out of the poll. The error is
    /// there where this is the first failure of a run, the one to report.
    Failed(Option<io::Error>),
}

/// How a listener stands after the accepts made of it: whether it sits out of
/// the poll, and whether a failure is the first of a run.
///
/// The accept loops of the forwards and of the servers' doors each keep one.
#[derive(Debug, Default)]
pub(crate) struct Backoff {
    /// When a listener sitting out a failure is polled again; `None` while it is
    /// polled.
    resumes: Option<Instant>,
    /// Whether a connection could not be taken since the last one was. Only the
    /// first of a run of them is reported.
    failing: bool,
}

impl Backoff {
    /// When a listener sitting out a failure is polled again, and `None` for one
    /// to poll.
    pub(crate) fn resumes(&self) -> Option<Instant> {
        self.resumes
    }

    /// Sits the listener out for `rest`, which bounds a test's next wait.
    #[cfg(test)]
    pub(crate) fn sit_out_for(&mut self, rest: Duration) {
        self.resumes = Instant::now().checked_add(rest);
    }

    /// Returns a listener that has sat out its failure as of `now` to the poll.
    pub(crate) fn expire(&mut self, now: Instant) {
        if self.resumes.is_some_and(|at| at <= now) {
            self.resumes = None;
        }
    }

    /// Reads what an accept made at `now` came to. A failure of the host's sits
    /// the listener out for [`ACCEPT_BACKOFF`].
    pub(crate) fn judge<T>(&mut self, accepted: io::Result<T>, now: Instant) -> Accepted<T> {
        match accepted {
            Ok(connection) => Accepted::Taken(connection),
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock => Accepted::Empty,
                io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => Accepted::Passed,
                _ => {
                    self.resumes = now.checked_add(ACCEPT_BACKOFF);
                    Accepted::Failed(self.turned_away().then_some(error))
                }
            },
        }
    }

    /// Counts a connection that was not taken into the run of failures, and
    /// answers whether it is the first of the run.
    pub(crate) fn turned_away(&mut self) -> bool {
        !std::mem::replace(&mut self.failing, true)
    }

    /// Ends a run of failures: a connection was taken.
    pub(crate) fn taken(&mut self) {
        self.failing = false;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn a_set_answers_the_slots_that_are_ready_in_order() {
        let (quiet, room) = io::pipe().expect("a pipe");
        // Shut rather than dropped, since a test beside this one that forks
        // holds a copy of it until its child executes.
        let (ended, _peer) = UnixStream::pair().expect("a socket pair");
        ended.shutdown(Shutdown::Both).expect("the socket shuts");
        let mut set = PollSet::until(None);
        set.watch("quiet", &quiet, PollFlags::IN);
        // A hangup is reported whatever was asked.
        set.watch("ended", &ended, PollFlags::empty());
        set.watch("room", &room, PollFlags::OUT);
        assert_eq!(
            set.wait().expect("the poll"),
            [("ended", PollFlags::HUP), ("room", PollFlags::OUT)]
        );
    }

    #[test]
    fn a_wake_is_heard_from_when_it_is_sent() {
        let wake = Wake::new().expect("an eventfd");
        let heard = || {
            let mut set = PollSet::until(Some(Instant::now()));
            set.watch((), &wake, PollFlags::IN);
            !set.wait().expect("the poll").is_empty()
        };
        assert!(!heard(), "a new wake is heard");
        wake.send();
        assert!(heard());
        wake.send();
        assert!(heard(), "a second send took the first back");
    }

    #[test]
    fn a_wait_ends_at_its_deadline_and_at_once_past_it() {
        let (quiet, _held) = io::pipe().expect("a pipe");
        let began = Instant::now();
        let deadline = began + Duration::from_millis(50);
        for _ in 0..2 {
            let mut set = PollSet::until(Some(deadline));
            set.watch((), &quiet, PollFlags::IN);
            assert!(set.wait().expect("the poll").is_empty());
            // `poll` rounds its timeout up, so the first wait is never short.
            assert!(Instant::now() >= deadline);
        }
    }

    #[test]
    fn a_connection_that_went_before_it_was_taken_is_passed_over() {
        let now = Instant::now();
        let mut backoff = Backoff::default();
        for kind in [io::ErrorKind::ConnectionAborted, io::ErrorKind::Interrupted] {
            let judged = backoff.judge::<()>(Err(kind.into()), now);
            assert!(matches!(judged, Accepted::Passed), "{kind:?}: {judged:?}");
        }
        let judged = backoff.judge::<()>(Err(io::ErrorKind::WouldBlock.into()), now);
        assert!(matches!(judged, Accepted::Empty));
        assert!(backoff.resumes().is_none(), "the listener is still polled");
        assert!(backoff.turned_away(), "none of them was a failure");
    }

    #[test]
    fn a_failure_of_the_hosts_sits_the_listener_out_and_is_said_once_a_run() {
        let now = Instant::now();
        let exhausted = || Err::<(), _>(io::Error::from(Errno::MFILE));
        let mut backoff = Backoff::default();
        assert!(matches!(
            backoff.judge(exhausted(), now),
            Accepted::Failed(Some(_))
        ));
        assert_eq!(backoff.resumes(), now.checked_add(ACCEPT_BACKOFF));
        backoff.expire(now);
        assert!(backoff.resumes().is_some(), "polled again too soon");
        let later = now + 2 * ACCEPT_BACKOFF;
        backoff.expire(later);
        assert!(backoff.resumes().is_none());
        assert!(matches!(
            backoff.judge(exhausted(), later),
            Accepted::Failed(None)
        ));
        assert!(!backoff.turned_away(), "one of the same run");
        // A connection taken ends the run.
        assert!(matches!(backoff.judge(Ok(()), later), Accepted::Taken(())));
        backoff.taken();
        assert!(backoff.turned_away());
    }
}
