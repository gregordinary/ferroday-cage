//! What a session writes to a connection, on a thread of the connection's
//! own: responses, an exec's events, and its seccomp reports.
//!
//! A client that stops reading holds up only its own connection. Its writer
//! holds responses without a bound, since none may be dropped, and the session
//! closes a connection that lets them pile up; an exec's seccomp reports are
//! handed on by a thread of their own, which writes the exec's response once
//! the last of them is written.

use std::io::{self, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ferroday_cage::{Reports, SeccompReport};
use serde_json::Value;

use super::protocol::exec_event;
use crate::events::{self, Event};
use crate::output::QUEUED_REPORTS;
use crate::seccomp::LAST_REPORTS;

/// The most responses a connection's writer holds unwritten before the server
/// takes the client for one that does not read, and closes the connection.
const MAX_UNWRITTEN: usize = 256;

/// How often a thread handing on an exec's reports looks for the exec's end
/// while the reports go on.
const REPORTS_GLANCE: Duration = Duration::from_millis(50);

/// What a connection's writer writes, in the order it is handed them.
enum Line {
    /// An event a report made, which is dropped and counted where the writer
    /// holds [`QUEUED_REPORTS`] of them already.
    Report(Vec<u8>),
    /// A response or an event the client is owed, which is never dropped.
    Owed(Vec<u8>),
}

/// A connection's writer: a thread of its own that writes what it is handed,
/// so a client that stops reading holds up only its own connection.
///
/// A second answer to what the CLI's `output::Reports` answers, a thread
/// writing what others hand it without their waiting on its reader. That one
/// carries reports alone, any of which it may drop; a connection's writer also
/// carries responses, which it must not, so it holds those without a bound and
/// the session closes a connection that lets them pile up.
pub(super) struct Outbox {
    /// Where the lines go to the writer.
    queue: Sender<Line>,
    /// The reports and the owed lines handed over and not yet written.
    counts: Arc<Counts>,
    /// The socket, to shut where the writer cannot deliver at the session's
    /// end.
    stream: UnixStream,
    /// Hangs up once the writer has finished.
    finished: Receiver<()>,
    /// The writer.
    writer: JoinHandle<()>,
}

/// What a connection's writer holds, counted for the threads handing it lines.
#[derive(Default)]
struct Counts {
    /// Reports handed over and not yet written.
    reports: AtomicUsize,
    /// Reports dropped since the writer last said how many.
    dropped: AtomicUsize,
    /// Owed lines handed over and not yet written.
    owed: AtomicUsize,
}

/// A handle for a thread other than the session's to hand a connection lines.
#[derive(Clone)]
pub(super) struct OutboxHandle {
    queue: Sender<Line>,
    counts: Arc<Counts>,
}

impl OutboxHandle {
    /// Hands over a report's line, or drops and counts it where the writer
    /// holds [`QUEUED_REPORTS`] already.
    fn offer(&self, line: Vec<u8>) {
        if self.counts.reports.load(Ordering::Relaxed) >= QUEUED_REPORTS {
            self.counts.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.counts.reports.fetch_add(1, Ordering::Relaxed);
        if self.queue.send(Line::Report(line)).is_err() {
            self.counts.reports.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Hands over a line the client is owed. Answers `false` where the writer
    /// already holds [`MAX_UNWRITTEN`] of them, which the client has not read.
    fn deliver(&self, line: Vec<u8>) -> bool {
        if self.counts.owed.load(Ordering::Relaxed) >= MAX_UNWRITTEN {
            return false;
        }
        self.counts.owed.fetch_add(1, Ordering::Relaxed);
        if self.queue.send(Line::Owed(line)).is_err() {
            self.counts.owed.fetch_sub(1, Ordering::Relaxed);
        }
        true
    }
}

impl Outbox {
    /// Starts the writer for `stream`.
    pub(super) fn start(stream: &UnixStream) -> io::Result<Outbox> {
        let (queue, lines) = mpsc::channel();
        let (done, finished) = mpsc::sync_channel(0);
        let counts = Arc::new(Counts::default());
        let mut out = stream.try_clone()?;
        let writer = std::thread::Builder::new()
            .name("fcage-connection".to_string())
            .spawn({
                let counts = Arc::clone(&counts);
                move || {
                    write_lines(&mut out, &lines, &counts);
                    drop(done);
                }
            })?;
        Ok(Outbox {
            queue,
            counts,
            stream: stream.try_clone()?,
            finished,
            writer,
        })
    }

    /// A handle for another thread.
    pub(super) fn handle(&self) -> OutboxHandle {
        OutboxHandle {
            queue: self.queue.clone(),
            counts: Arc::clone(&self.counts),
        }
    }

    /// Hands over a line the client is owed; see [`OutboxHandle::deliver`].
    pub(super) fn deliver(&self, line: Vec<u8>) -> bool {
        self.handle().deliver(line)
    }

    /// Lets the writer deliver what it holds, by `deadline` at the latest, and
    /// then shuts the socket, which ends a write the client never takes.
    pub(super) fn finish(self, deadline: Option<Instant>) {
        let Outbox {
            queue,
            stream,
            finished,
            writer,
            ..
        } = self;
        drop(queue);
        let patience = deadline.map_or(Duration::ZERO, |at| {
            at.saturating_duration_since(Instant::now())
        });
        if let Err(RecvTimeoutError::Timeout) = finished.recv_timeout(patience) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let _ = writer.join();
    }
}

/// The writer's body: writes each line as it comes, until every sender is gone
/// or the client stops taking them, and says before an owed line how many
/// reports it dropped.
fn write_lines(out: &mut UnixStream, lines: &Receiver<Line>, counts: &Counts) {
    let mut broken = false;
    let mut write = |out: &mut UnixStream, bytes: &[u8]| {
        if !broken && out.write_all(bytes).is_err() {
            broken = true;
        }
    };
    loop {
        let line = match lines.try_recv() {
            Ok(line) => line,
            Err(TryRecvError::Empty) => {
                say_dropped(out, counts, &mut write);
                match lines.recv() {
                    Ok(line) => line,
                    Err(_) => break,
                }
            }
            Err(TryRecvError::Disconnected) => break,
        };
        match line {
            Line::Report(bytes) => {
                counts.reports.fetch_sub(1, Ordering::Relaxed);
                write(out, &bytes);
            }
            Line::Owed(bytes) => {
                say_dropped(out, counts, &mut write);
                counts.owed.fetch_sub(1, Ordering::Relaxed);
                write(out, &bytes);
            }
        }
    }
    say_dropped(out, counts, &mut write);
}

/// Writes a `dropped` event for the reports dropped since the last, where any
/// were.
fn say_dropped(
    out: &mut UnixStream,
    counts: &Counts,
    write: &mut impl FnMut(&mut UnixStream, &[u8]),
) {
    let count = counts.dropped.swap(0, Ordering::Relaxed);
    if count > 0 {
        let plural = if count == 1 { "" } else { "s" };
        let event = Event::dropped(
            "fcage",
            count as u64,
            format!(
                "fcage: dropped {count} report{plural} while the connection was not taking them"
            ),
        );
        write(out, &event.line());
    }
}

/// The thread handing an exec's seccomp reports to its connection, which
/// writes the exec's response once the last of them is written.
pub(super) struct ExecReports;

impl ExecReports {
    /// Starts handing on `reports` for the exec `id` started, to `outbox`, and
    /// returns where the response goes once the exec has ended.
    pub(super) fn start(
        reports: Reports<SeccompReport>,
        outbox: OutboxHandle,
        id: Value,
    ) -> io::Result<Sender<Vec<u8>>> {
        let (handoff, response) = mpsc::channel();
        std::thread::Builder::new()
            .name("fcage-exec-reports".to_string())
            .spawn(move || hand_on(&reports, &outbox, &id, &response))?;
        Ok(handoff)
    }
}

/// The thread's body: hands on each report until they end, or until
/// [`LAST_REPORTS`] past the exec's end, and then writes the response.
///
/// The reports end once no process the exec's filter governs is left, which a
/// process it left behind holds off; the response is not held for that.
fn hand_on(
    reports: &Reports<SeccompReport>,
    outbox: &OutboxHandle,
    id: &Value,
    response: &Receiver<Vec<u8>>,
) {
    let mut owed = None;
    let mut until = None;
    let mut lingering = false;
    loop {
        if owed.is_none() {
            match response.try_recv() {
                Ok(line) => {
                    owed = Some(line);
                    until = Instant::now().checked_add(LAST_REPORTS);
                }
                // The connection went: nothing is owed, and the reports are
                // handed on to nobody.
                Err(TryRecvError::Disconnected) => return,
                Err(TryRecvError::Empty) => {}
            }
        }
        let patience = match until {
            Some(at) => at.saturating_duration_since(Instant::now()),
            None => REPORTS_GLANCE,
        };
        match reports.recv_timeout(patience) {
            Ok(report) => outbox.offer(exec_event(&events::seccomp(&report), id)),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if until.is_some_and(|at| Instant::now() >= at) {
                    lingering = true;
                    break;
                }
            }
        }
    }
    let dropped = reports.dropped();
    if dropped > 0 {
        let plural = if dropped == 1 { "" } else { "s" };
        let event = Event::dropped(
            "seccomp",
            dropped,
            format!(
                "fcage: the seccomp filter dropped {dropped} report{plural} its queue had no room \
                 for"
            ),
        );
        outbox.deliver(exec_event(&event, id));
    }
    if lingering {
        let event = Event::warning(
            "fcage: a process the command left behind still runs under the seccomp filter, and \
             what it refuses from here on is not written"
                .to_string(),
        );
        outbox.deliver(exec_event(&event, id));
    }
    let owed = match owed {
        Some(line) => Some(line),
        None => response.recv().ok(),
    };
    if let Some(line) = owed {
        outbox.deliver(line);
    }
}
