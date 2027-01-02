//! A bounded queue from a part of the library to its caller, which its source
//! never waits on and its reader can wait for in a `poll` of its own.
//!
//! The [report queues](crate::reports) are each one, and so are the network
//! stack's requests. What a full queue costs differs between them, a report
//! dropped and a request not made, so [`Sending::try_send`] hands back what did
//! not go and each decides.
//!
//! # The descriptor
//!
//! The receiving end is a descriptor too ([`AsFd`]), readable while something
//! waits in the queue and from when the source has finished. It is the far end
//! of a [`Wake`] the source sends after each thing it queues, and once more as
//! it goes.
//!
//! Taking something leaves the descriptor as it is. A take that finds the queue
//! empty clears it, and then looks once more: what the source queued between
//! the look and the clear had its wake cleared with the rest. Where the second
//! look finds something, or finds the source gone, the reader sends the wake
//! itself, for whatever else waits and for an end that stays readable. So the
//! descriptor is never quiet over something that waits. It can stay readable
//! past the last thing taken, until a take finds nothing.

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::mpsc::{
    Receiver, RecvError, RecvTimeoutError, SyncSender, TryRecvError, TrySendError,
};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::poll::{Wake, Woken};

/// A queue that holds `capacity` items: its sending end and its receiving end.
pub(crate) fn bounded<T>(capacity: usize) -> std::io::Result<(Sending<T>, Receiving<T>)> {
    let (wake, woken) = Wake::new()?;
    let wake = Arc::new(wake);
    let (queue, received) = std::sync::mpsc::sync_channel(capacity);
    Ok((
        Sending {
            queue: Some(queue),
            wake: Arc::clone(&wake),
        },
        Receiving {
            queue: Mutex::new(received),
            woken,
            wake,
        },
    ))
}

/// The sending end of a queue: the source's, which never waits.
pub(crate) struct Sending<T> {
    /// The queue, or `None` once a send has found its receiving end gone.
    queue: Option<SyncSender<T>>,
    /// Sent after each item queued, and as this drops.
    wake: Arc<Wake>,
}

impl<T> Sending<T> {
    /// Whether the receiving end was still there when something was last sent.
    /// A source asks before it makes what nobody would read.
    pub(crate) fn is_heard(&self) -> bool {
        self.queue.is_some()
    }

    /// Queues `item` without waiting, or hands it back: as
    /// [`TrySendError::Full`] where the queue has no room for it, and as
    /// [`TrySendError::Disconnected`] where the receiving end is gone, as every
    /// later send then finds it.
    pub(crate) fn try_send(&mut self, item: T) -> Result<(), TrySendError<T>> {
        let Some(queue) = &self.queue else {
            return Err(TrySendError::Disconnected(item));
        };
        let sent = queue.try_send(item);
        match &sent {
            // After the item, so the reader the wake reaches finds it.
            Ok(()) => self.wake.send(),
            Err(TrySendError::Full(_)) => {}
            Err(TrySendError::Disconnected(_)) => self.queue = None,
        }
        sent
    }
}

impl<T> Drop for Sending<T> {
    fn drop(&mut self) {
        // The queue goes first, so the reader the wake reaches finds the
        // source gone. As a field it would outlive this body, and a reader
        // could then clear the wake over a queue that only looked open.
        self.queue = None;
        self.wake.send();
    }
}

/// The receiving end of a queue: the caller's, which reads it from any thread,
/// one at a time, and polls it as a descriptor.
pub(crate) struct Receiving<T> {
    /// The queue. Its own receiver can serve only one thread, and the lock is
    /// what lets this be shared.
    queue: Mutex<Receiver<T>>,
    /// What a caller polls; see the module's documentation.
    woken: Woken,
    /// The source's wake, which a take that cleared it over something sends
    /// again.
    wake: Arc<Wake>,
}

impl<T> Receiving<T> {
    /// Waits for the next item, and answers [`RecvError`] once the source has
    /// finished and everything it queued is taken.
    pub(crate) fn recv(&self) -> Result<T, RecvError> {
        self.queue().recv()
    }

    /// Takes the next item, if one waits.
    pub(crate) fn try_recv(&self) -> Result<T, TryRecvError> {
        let queue = self.queue();
        match queue.try_recv() {
            Err(TryRecvError::Empty) => self.look_again(&queue),
            taken => taken,
        }
    }

    /// Waits for the next item, for at most `timeout`.
    pub(crate) fn recv_timeout(&self, timeout: Duration) -> Result<T, RecvTimeoutError> {
        let queue = self.queue();
        match queue.recv_timeout(timeout) {
            Err(RecvTimeoutError::Timeout) => {
                self.look_again(&queue).map_err(|nothing| match nothing {
                    TryRecvError::Empty => RecvTimeoutError::Timeout,
                    TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
                })
            }
            taken => taken,
        }
    }

    /// Quiets the descriptor over a queue just found empty, and takes what was
    /// queued meanwhile; see the module's documentation.
    fn look_again(&self, queue: &Receiver<T>) -> Result<T, TryRecvError> {
        self.woken.clear();
        let taken = queue.try_recv();
        if !matches!(taken, Err(TryRecvError::Empty)) {
            self.wake.send();
        }
        taken
    }

    /// The queue, which nothing that can panic ever holds.
    fn queue(&self) -> MutexGuard<'_, Receiver<T>> {
        crate::lock::take(&self.queue)
    }
}

impl<T> AsFd for Receiving<T> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.woken.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use rustix::event::{PollFd, PollFlags};

    use super::*;
    use crate::poll;

    /// How long a test waits for a queue's descriptor to say something waits.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// Whether `queue`'s descriptor is readable within `patience`.
    fn readable_within<T>(queue: &Receiving<T>, patience: Duration) -> bool {
        let mut fds = [PollFd::new(queue, PollFlags::IN)];
        rustix::event::poll(&mut fds, Some(&poll::timeout(patience))).expect("poll") == 1
    }

    /// Whether `queue`'s descriptor is readable now.
    fn readable<T>(queue: &Receiving<T>) -> bool {
        readable_within(queue, Duration::ZERO)
    }

    #[test]
    fn the_descriptor_is_readable_while_something_waits() {
        let (mut sending, receiving) = bounded(4).expect("a queue");
        assert!(!readable(&receiving), "an empty queue is readable");
        sending.try_send(0).expect("room");
        sending.try_send(1).expect("room");
        assert!(readable(&receiving));
        assert_eq!(receiving.try_recv(), Ok(0));
        assert!(readable(&receiving), "one still waits");
        assert_eq!(receiving.try_recv(), Ok(1));
        // Readable past the last, until a take finds nothing.
        assert_eq!(receiving.try_recv(), Err(TryRecvError::Empty));
        assert!(!readable(&receiving), "nothing waits");
        sending.try_send(2).expect("room");
        assert!(readable(&receiving), "quiet over what was queued since");
    }

    #[test]
    fn a_wait_that_times_out_quiets_the_descriptor_as_a_take_that_finds_nothing_does() {
        let (mut sending, receiving) = bounded(4).expect("a queue");
        sending.try_send(0).expect("room");
        assert_eq!(receiving.recv(), Ok(0));
        assert!(readable(&receiving), "a blocking take cleared the wake");
        assert_eq!(
            receiving.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Timeout)
        );
        assert!(!readable(&receiving));
    }

    #[test]
    fn the_descriptor_stays_readable_once_the_source_has_finished() {
        let (mut sending, receiving) = bounded(4).expect("a queue");
        sending.try_send(0).expect("room");
        drop(sending);
        assert_eq!(receiving.try_recv(), Ok(0));
        for _ in 0..3 {
            assert!(readable(&receiving));
            assert_eq!(receiving.try_recv(), Err(TryRecvError::Disconnected));
        }
        assert!(readable(&receiving));
        assert_eq!(
            receiving.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Disconnected)
        );
        assert!(readable(&receiving));

        // A source that finishes over a queue found empty is heard too.
        let (sending, receiving) = bounded::<u32>(4).expect("a queue");
        assert_eq!(receiving.try_recv(), Err(TryRecvError::Empty));
        drop(sending);
        assert!(readable(&receiving));
        assert_eq!(receiving.try_recv(), Err(TryRecvError::Disconnected));
    }

    /// The second look stands in for the race it settles: something queued, or
    /// the source gone, between a take that found nothing and the clear.
    #[test]
    fn a_wake_cleared_over_something_is_sent_again() {
        let (mut sending, receiving) = bounded(4).expect("a queue");
        sending.try_send(0).expect("room");
        sending.try_send(1).expect("room");
        assert_eq!(receiving.look_again(&receiving.queue()), Ok(0));
        assert!(readable(&receiving), "quiet over the one that still waits");
        assert_eq!(receiving.try_recv(), Ok(1));

        drop(sending);
        assert_eq!(
            receiving.look_again(&receiving.queue()),
            Err(TryRecvError::Disconnected)
        );
        assert!(readable(&receiving), "quiet over the source's end");
    }

    #[test]
    fn a_full_queue_and_a_reader_gone_hand_the_item_back() {
        let (mut sending, receiving) = bounded(1).expect("a queue");
        sending.try_send(0).expect("room");
        assert!(matches!(sending.try_send(1), Err(TrySendError::Full(1))));
        assert!(sending.is_heard());
        drop(receiving);
        assert!(matches!(
            sending.try_send(2),
            Err(TrySendError::Disconnected(2))
        ));
        assert!(!sending.is_heard());
        assert!(matches!(
            sending.try_send(3),
            Err(TrySendError::Disconnected(3))
        ));
    }

    /// A reader that takes only when the descriptor says something waits, and
    /// goes back to its poll after each take or each take that finds nothing,
    /// reads everything a source sends as fast as it can, and its end. A wake
    /// lost between a take that found nothing and the clear after it would
    /// leave the reader in its poll with something queued.
    #[test]
    fn a_reader_that_polls_misses_nothing_of_a_source_that_races_it() {
        const SENT: u32 = 20_000;
        for drains in [false, true] {
            let (mut sending, receiving) = bounded(8).expect("a queue");
            let stalled = AtomicBool::new(false);
            let taken = std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut next = 0;
                    while next < SENT && !stalled.load(Ordering::Relaxed) {
                        match sending.try_send(next) {
                            Ok(()) => next += 1,
                            Err(TrySendError::Full(_)) => std::thread::yield_now(),
                            Err(TrySendError::Disconnected(_)) => break,
                        }
                    }
                    drop(sending);
                });
                let mut taken = Vec::new();
                'reading: loop {
                    if !readable_within(&receiving, PATIENCE) {
                        stalled.store(true, Ordering::Relaxed);
                        break;
                    }
                    loop {
                        match receiving.try_recv() {
                            Ok(item) => taken.push(item),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => break 'reading,
                        }
                        if !drains {
                            break;
                        }
                    }
                }
                taken
            });
            assert!(
                !stalled.load(Ordering::Relaxed),
                "the descriptor went quiet with {} of {SENT} taken",
                taken.len()
            );
            assert!(taken.into_iter().eq(0..SENT), "drains: {drains}");
        }
    }
}
