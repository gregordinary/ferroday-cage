//! Report queues: what a part of the library tells its caller as it works,
//! delivered without that part waiting on a reader.
//!
//! The part that makes the reports offers each one through its [`Reporter`]
//! to a queue of [`QUEUED_REPORTS`], and the caller reads them from the
//! queue's other end, a [`Reports`]. A report the queue has no room for is
//! dropped and counted, so a reader that falls behind, or never reads, costs
//! reports and never the work they describe. The network stack's pump serves
//! every flow of the sandbox on one thread, and a wait on a reader would stall
//! them all.
//!
//! The queue is a [`queue`](crate::queue), which is what makes its receiving
//! end a descriptor a caller can poll.
//!
//! `fcage` hands its own lines to standard error the same way, through its
//! `output::Reports`. The two do not share code, since the CLI's queue is the
//! CLI's and this one is part of the library's API.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvError, RecvTimeoutError, TryRecvError, TrySendError};
use std::time::Duration;

use crate::queue::{Receiving, Sending};

/// The most reports a queue holds for its reader before a further one is
/// dropped.
///
/// Each slot holds a pointer to its report, since the queue allocates every
/// slot when it is made: a source whose caller never reads its reports holds
/// those 1024 reports at most, and the empty queue costs a few kilobytes.
pub(crate) const QUEUED_REPORTS: usize = 1024;

/// Written out as 1024 in this module's documentation and `Reports`', in
/// `Running::take_seccomp_reports`' and `NetStackHandle::take_reports`', and in
/// the guide's hardening and userspace-networking chapters.
const _: () = assert!(QUEUED_REPORTS == 1024);

/// The receiving end of a stream of reports.
///
// Each source is feature-gated, so the sentence naming it, and its intra-doc
// link, is gated with it, per the crate-level convention.
#[cfg_attr(
    feature = "netstack",
    doc = "The network stack's decisions arrive in one, from
[`NetStackHandle::take_reports`](crate::NetStackHandle::take_reports)."
)]
#[cfg_attr(
    feature = "hardening",
    doc = "A seccomp filter's refusals arrive in one, from
[`Running::take_seccomp_reports`](crate::Running::take_seccomp_reports)."
)]
///
/// Whatever makes the reports never waits on their reader. The queue holds
/// 1024 reports, and a report it has no room for is dropped and counted, which
/// [`dropped`](Self::dropped) answers. A reader that keeps up therefore loses
/// nothing, and one that falls behind, or never reads, loses reports and
/// nothing else.
///
/// The reports end once their source has finished and every report it queued
/// has been read: [`recv`](Self::recv) then answers [`RecvError`]. Each source
/// says when it finishes. A thread that reads them in a loop therefore ends
/// having read everything.
///
/// One reader reads at a time: a second thread's call waits for the first's to
/// return.
///
/// # In a poll loop
///
/// A program that already waits on descriptors waits for the reports with
/// them: the receiving end is a descriptor ([`AsFd`]), readable while a report
/// waits and from when the source has finished. Take the reports with
/// [`try_recv`](Self::try_recv) when it is readable, until that answers
/// [`TryRecvError::Empty`], or [`TryRecvError::Disconnected`] at their end.
pub struct Reports<T> {
    /// The queue's receiving end.
    queue: Receiving<Box<T>>,
    /// How many reports the queue had no room for.
    dropped: Arc<AtomicU64>,
}

impl<T> Reports<T> {
    /// Waits for the next report.
    ///
    /// Answers [`RecvError`] once the source has finished and every report has
    /// been read.
    pub fn recv(&self) -> Result<T, RecvError> {
        self.queue.recv().map(|report| *report)
    }

    /// Takes the next report, if one is waiting.
    ///
    /// Answers [`TryRecvError::Empty`] where none is, and
    /// [`TryRecvError::Disconnected`] once the source has finished and every
    /// report has been read.
    pub fn try_recv(&self) -> Result<T, TryRecvError> {
        self.queue.try_recv().map(|report| *report)
    }

    /// Waits for the next report, for at most `timeout`.
    ///
    /// Answers [`RecvTimeoutError::Timeout`] where none arrived in that time,
    /// and [`RecvTimeoutError::Disconnected`] once the source has finished and
    /// every report has been read.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<T, RecvTimeoutError> {
        self.queue.recv_timeout(timeout).map(|report| *report)
    }

    /// How many reports the source has dropped so far because the queue was
    /// full.
    ///
    /// The count is final once [`recv`](Self::recv) has answered
    /// [`RecvError`], since the source has finished by then.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl<T> AsFd for Reports<T> {
    /// The descriptor a poll loop waits for the reports on, readable while a
    /// report waits and from when the source has finished.
    ///
    /// Register it with an event loop as readable, level-triggered, and take
    /// the reports with [`try_recv`](Reports::try_recv) each time it is
    /// readable. It can stay readable past the last report taken, and a
    /// `try_recv` or a [`recv_timeout`](Reports::recv_timeout) that finds none
    /// quiets it until the next. So a loop that polls takes with `try_recv`,
    /// since [`recv`](Reports::recv) would wait there. Once the reports have
    /// ended it is readable for good.
    ///
    /// Poll it, and neither read from it nor write to it. A duplicate, such as
    /// one an event loop that owns its descriptors takes, says the same.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.queue.as_fd()
    }
}

impl<T> fmt::Debug for Reports<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reports")
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

/// Where a source offers its reports: the sending end of the queue a
/// [`Reports`] reads.
pub(crate) struct Reporter<T> {
    /// The queue. Once its receiving end is gone, the source makes no report
    /// at all.
    queue: Sending<Box<T>>,
    /// How many reports the queue had no room for, which the receiving end
    /// reads.
    dropped: Arc<AtomicU64>,
}

impl<T> Reporter<T> {
    /// A reporter, and the receiving end of its queue, which holds
    /// [`QUEUED_REPORTS`]. Fails where the queue's descriptor cannot be made.
    pub(crate) fn new() -> std::io::Result<(Reporter<T>, Reports<T>)> {
        Reporter::holding(QUEUED_REPORTS)
    }

    /// A reporter whose queue holds `capacity` reports, and the queue's
    /// receiving end.
    pub(crate) fn holding(capacity: usize) -> std::io::Result<(Reporter<T>, Reports<T>)> {
        let (queue, received) = crate::queue::bounded(capacity)?;
        let dropped = Arc::new(AtomicU64::new(0));
        Ok((
            Reporter {
                queue,
                dropped: Arc::clone(&dropped),
            },
            Reports {
                queue: received,
                dropped,
            },
        ))
    }

    /// Offers the report `report` makes to the queue, or drops it and counts
    /// it where the queue is full. Never waits.
    ///
    /// The report is made only where its receiving end is still there to read
    /// it.
    pub(crate) fn offer(&mut self, report: impl FnOnce() -> T) {
        if !self.queue.is_heard() {
            return;
        }
        match self.queue.try_send(Box::new(report())) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_drops_and_counts_and_never_waits() {
        let (mut reporter, reports) = Reporter::holding(4).expect("a report queue");
        for index in 0..10 {
            reporter.offer(|| index);
        }
        assert_eq!(reports.dropped(), 6);
        // The four the queue held are the first four, in order.
        for index in 0..4 {
            assert_eq!(reports.try_recv(), Ok(index));
        }
        assert_eq!(reports.try_recv(), Err(TryRecvError::Empty));
        // Room again, so the next is queued.
        reporter.offer(|| 10);
        assert_eq!(reports.try_recv(), Ok(10));
        assert_eq!(reports.dropped(), 6);
    }

    #[test]
    fn the_reports_end_once_the_source_has_finished_and_they_are_read() {
        let (mut reporter, reports) = Reporter::holding(4).expect("a report queue");
        reporter.offer(|| 0);
        drop(reporter);
        assert_eq!(reports.recv(), Ok(0));
        assert_eq!(reports.recv(), Err(RecvError));
        assert_eq!(
            reports.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Disconnected)
        );
        assert_eq!(reports.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn nothing_is_made_once_the_receiving_end_is_gone() {
        let (mut reporter, reports) = Reporter::<u32>::holding(4).expect("a report queue");
        drop(reports);
        // The first offer finds the receiving end gone; neither it nor any
        // later offer is counted, and no later report is made at all.
        reporter.offer(|| 0);
        let mut made = false;
        reporter.offer(|| {
            made = true;
            1
        });
        assert!(!made);
    }
}
