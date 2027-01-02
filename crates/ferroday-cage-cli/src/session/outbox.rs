//! What a session writes to a connection: responses, an exec's events, and its
//! seccomp reports.
//!
//! A line is written where it is made, as far as the socket takes it without
//! waiting, and what is left is written on a thread of the connection's own, so
//! a client that stops reading holds up only its own connection. A terminal
//! exec's `started` carries the terminal's primary on its first byte, wherever
//! that byte is written, and the session's copy closes once it has gone, so the
//! client holds the only one. Its writer
//! holds what the client is owed up to a bound, and drops none of it: a line
//! past the bound ends the connection, as does a write that fails, so a client
//! reads all it is owed or the end of its connection. The writer holds an
//! exec's seccomp reports up to a bound of their own, and drops and counts
//! those past it. They are handed on by a thread of their own, which writes
//! the exec's response once the last of them is written.
//!
//! A connection that has ended, however it ended, gives back its thread, its
//! socket and what it held at once, whatever its client does: the socket is
//! shut down, which ends a write the client never takes, and the writer is
//! joined.

use std::collections::VecDeque;
use std::io;
use std::net::Shutdown;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ferroday_cage::{Pty, Reports, SeccompReport};
use rustix::event::{PollFd, PollFlags};
use serde_json::Value;

use super::connection::BATCH;
use super::protocol::exec_event;
use super::wire::{send_message, send_now};
use crate::events::{self, Event};
use crate::output::QUEUED_REPORTS;
use crate::poll::{self, Wake};
use crate::seccomp::{LAST_REPORTS, LINGERING};

/// The most lines a client is owed that its connection's writer holds
/// unwritten before the server takes the client for one that does not read,
/// and ends the connection. The writer holds none until the socket is full.
const MAX_UNWRITTEN: usize = 256;

/// The most bytes those lines may come to.
///
/// A response is some hundred bytes, and [`MAX_UNWRITTEN`] of them a small part
/// of this. One refusing a request quotes what it refuses, and is the longest a
/// connection carries: [`Refusal`](super::protocol::Refusal) cuts its text
/// short, so a connection holds tens of the longest, however JSON spells them.
const MAX_UNWRITTEN_BYTES: usize = 1 << 20;

/// Written out as 256 and as a mebibyte in the session module's documentation.
const _: () = assert!(MAX_UNWRITTEN == 256 && MAX_UNWRITTEN_BYTES == 1024 * 1024);

/// What a connection's writer writes, in the order it is handed them.
enum Line {
    /// An event a report made, which is dropped and counted where the writer
    /// holds [`QUEUED_REPORTS`] of them already.
    Report(Vec<u8>),
    /// A response or an event the client is owed, which is never dropped while
    /// the connection is open, and the terminal that goes with its first byte
    /// where it is a terminal exec's `started`.
    Owed(Vec<u8>, Option<Pty>),
}

/// A connection's writer: a thread of its own that writes what it is handed,
/// so a client that stops reading holds up only its own connection.
///
/// A second answer to what the CLI's `output::Reports` answers, a thread
/// writing what others hand it without their waiting on its reader. That one
/// carries reports alone, any of which it may drop. A connection's writer also
/// carries responses, which it must not, so it ends the connection rather than
/// drop one; and it can be ended while its reader takes nothing.
///
/// Dropping it ends the connection: what it holds is let go, the socket is shut
/// down, and the writer is joined, which waits on no client.
pub(super) struct Outbox {
    /// What the writer holds, shared with it and with every handle.
    held: Arc<Held>,
    /// The writer, until it is joined.
    writer: Option<JoinHandle<()>>,
}

/// What a connection's writer holds, shared by it and the threads handing it
/// lines.
struct Held {
    /// The lines and how the connection stands, in one lock, so a bound is
    /// asked and what it admits is counted in one step.
    state: Mutex<State>,
    /// Told of each change to the state that a thread waits for: a line to
    /// write, and the connection's end.
    changed: Condvar,
    /// Sent as the connection ends, for a thread that waits for that in a poll.
    ended: Arc<Wake>,
}

/// How a connection's writer stands.
struct State {
    /// The socket, until the connection ends, to shut it down then.
    stream: Option<Arc<UnixStream>>,
    /// The lines handed over and not yet written.
    lines: VecDeque<Line>,
    /// Whether the first of them is the rest of one whose beginning is
    /// written, which nothing is written ahead of: the client reads one line
    /// to a line break.
    begun: bool,
    /// How many of them are reports.
    reports: usize,
    /// How many of them the client is owed.
    owed: usize,
    /// The bytes of those.
    owed_bytes: usize,
    /// Reports dropped since the writer last said how many.
    dropped: usize,
    /// Whether the writer is writing what it last took.
    writing: bool,
    /// The handles other threads hold, each of which may hand over more.
    handles: usize,
    /// The session has nothing more to hand over: the connection ends once
    /// what is held, and what the handles still hand over, is written.
    ending: bool,
    /// Sent as the connection ends; [`Held::ended`].
    ended: Arc<Wake>,
}

impl State {
    /// Whether the connection has ended: nothing more is taken or written.
    fn closed(&self) -> bool {
        self.stream.is_none()
    }

    /// Ends the connection: lets go of what is held, and shuts the socket
    /// down, which ends a write of the writer's that the client never takes.
    fn close(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
            self.ended.send();
        }
        self.lines = VecDeque::new();
    }

    /// Writes as much of `line` as the socket takes without waiting, where
    /// nothing is held ahead of it, and leaves the rest. `terminal` goes with
    /// the line's first byte, and is let go once that byte has gone. A write
    /// that fails ends the connection.
    ///
    /// The socket is what bounds it, rather than how soon the writer runs: a
    /// client that reads is never taken for one that does not, however much it
    /// asks at once.
    fn write_now(&mut self, line: &mut Vec<u8>, terminal: &mut Option<Pty>) {
        if self.writing || self.dropped > 0 || !self.lines.is_empty() {
            return;
        }
        let Some(stream) = &self.stream else {
            return;
        };
        let sent = match terminal {
            Some(terminal) => send_now(stream, line, &[terminal.as_fd()]),
            None => send_now(stream, line, &[]),
        };
        match sent {
            Ok(sent) => {
                drop(line.drain(..sent));
                if sent > 0 {
                    *terminal = None;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => self.close(),
        }
    }

    /// Holds `line`, of which `whole` bytes were handed over, for the writer:
    /// whole, or the rest of one the socket took the beginning of, which is
    /// then the first line held.
    fn hold(&mut self, line: Line, whole: usize) {
        let (Line::Report(rest) | Line::Owed(rest, _)) = &line;
        if rest.len() < whole {
            self.begun = true;
        }
        self.lines.push_back(line);
    }

    /// Takes the next thing to write: the rest of a line begun, the count of
    /// the reports dropped, where an owed line or nothing at all comes next,
    /// and otherwise the first line, with the terminal it carries.
    fn next(&mut self) -> Option<(Vec<u8>, Option<Pty>)> {
        let begun = std::mem::take(&mut self.begun);
        if self.dropped > 0 && !begun && !matches!(self.lines.front(), Some(Line::Report(_))) {
            return Some((dropped(std::mem::take(&mut self.dropped)), None));
        }
        match self.lines.pop_front()? {
            Line::Report(bytes) => {
                self.reports -= 1;
                Some((bytes, None))
            }
            Line::Owed(bytes, terminal) => {
                self.owed -= 1;
                self.owed_bytes -= bytes.len();
                Some((bytes, terminal))
            }
        }
    }
}

impl Held {
    /// Nothing held yet, for `stream`.
    fn new(stream: &Arc<UnixStream>) -> io::Result<Held> {
        let ended = Arc::new(Wake::new()?);
        Ok(Held {
            state: Mutex::new(State {
                stream: Some(Arc::clone(stream)),
                lines: VecDeque::new(),
                begun: false,
                reports: 0,
                owed: 0,
                owed_bytes: 0,
                dropped: 0,
                writing: false,
                handles: 0,
                ending: false,
                ended: Arc::clone(&ended),
            }),
            changed: Condvar::new(),
            ended,
        })
    }

    /// The state, which nothing that can panic ever holds.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands over a report's line, or drops and counts it where the writer
    /// holds [`QUEUED_REPORTS`] already.
    fn offer(&self, mut line: Vec<u8>) {
        let mut state = self.state();
        let whole = line.len();
        state.write_now(&mut line, &mut None);
        if state.closed() || line.is_empty() {
            return;
        }
        // One begun is finished, whatever the bound: half a line would make
        // nonsense of the next.
        if line.len() == whole && state.reports >= QUEUED_REPORTS {
            state.dropped += 1;
            return;
        }
        state.reports += 1;
        state.hold(Line::Report(line), whole);
        self.changed.notify_all();
    }

    /// Hands over a line the client is owed, and the terminal its first byte
    /// carries, where it carries one. A line that would put what the writer
    /// holds past [`MAX_UNWRITTEN`] or [`MAX_UNWRITTEN_BYTES`] ends the
    /// connection instead: the client does not read, and is told so by that
    /// end rather than left waiting for a line that never comes. A terminal
    /// that does not reach the client closes with the line that carried it.
    fn deliver(&self, mut line: Vec<u8>, mut terminal: Option<Pty>) {
        let mut state = self.state();
        let whole = line.len();
        state.write_now(&mut line, &mut terminal);
        if state.closed() || line.is_empty() {
            return;
        }
        let bytes = state.owed_bytes.saturating_add(line.len());
        if state.owed >= MAX_UNWRITTEN || bytes > MAX_UNWRITTEN_BYTES {
            state.close();
        } else {
            state.owed += 1;
            state.owed_bytes = bytes;
            state.hold(Line::Owed(line, terminal), whole);
        }
        self.changed.notify_all();
    }

    /// Ends the connection now.
    fn close(&self) {
        self.state().close();
        self.changed.notify_all();
    }

    /// Waits for the next thing to write, with the terminal it carries:
    /// `None` once the connection has ended, or is ending and nothing is left
    /// that could be.
    fn next(&self) -> Option<(Vec<u8>, Option<Pty>)> {
        let mut state = self.state();
        state.writing = false;
        loop {
            if state.closed() {
                return None;
            }
            if let Some(bytes) = state.next() {
                state.writing = true;
                return Some(bytes);
            }
            if state.ending && state.handles == 0 {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A handle for a thread other than the session's to hand a connection lines.
pub(super) struct OutboxHandle(Arc<Held>);

impl OutboxHandle {
    /// Hands over a report's line; see [`Held::offer`].
    fn offer(&self, line: Vec<u8>) {
        self.0.offer(line);
    }

    /// Hands over a line the client is owed; see [`Held::deliver`].
    fn deliver(&self, line: Vec<u8>) {
        self.0.deliver(line, None);
    }

    /// Whether the connection has ended.
    fn closed(&self) -> bool {
        self.0.state().closed()
    }

    /// What a thread polls for the connection's end, readable from then on.
    fn ended(&self) -> &Wake {
        &self.0.ended
    }
}

impl Drop for OutboxHandle {
    fn drop(&mut self) {
        self.0.state().handles -= 1;
        self.0.changed.notify_all();
    }
}

impl Outbox {
    /// Starts the writer for `stream`.
    pub(super) fn start(stream: &Arc<UnixStream>) -> io::Result<Outbox> {
        let held = Arc::new(Held::new(stream)?);
        let writer = std::thread::Builder::new()
            .name("fcage-connection".to_string())
            .spawn({
                let held = Arc::clone(&held);
                let stream = Arc::clone(stream);
                move || write_lines(&stream, &held)
            })?;
        Ok(Outbox {
            held,
            writer: Some(writer),
        })
    }

    /// A handle for another thread.
    pub(super) fn handle(&self) -> OutboxHandle {
        self.held.state().handles += 1;
        OutboxHandle(Arc::clone(&self.held))
    }

    /// Hands over a line the client is owed; see [`Held::deliver`].
    pub(super) fn deliver(&self, line: Vec<u8>) {
        self.held.deliver(line, None);
    }

    /// Hands over a line the client is owed with `terminal` on its first
    /// byte, and lets go of `terminal` once that byte is written, or once the
    /// connection ends with it unwritten; see [`Held::deliver`].
    pub(super) fn deliver_with(&self, line: Vec<u8>, terminal: Pty) {
        self.held.deliver(line, Some(terminal));
    }

    /// Whether the connection has ended, with the socket shut down: the client
    /// does not read what it is owed, or a write to it failed, or it was
    /// [ended](Self::end) and everything it was owed is written.
    pub(super) fn closed(&self) -> bool {
        self.held.state().closed()
    }

    /// Ends the connection once what it holds, and what its handles still hand
    /// over, is written, without waiting for that. The writer then shuts the
    /// socket down, which the session's poll reports as it reports a client's
    /// going.
    pub(super) fn end(&self) {
        self.held.state().ending = true;
        self.held.changed.notify_all();
    }

    /// Lets an [ending](Self::end) connection deliver what it holds, by
    /// `deadline` at the latest, and then ends it.
    pub(super) fn finish(self, deadline: Option<Instant>) {
        self.end();
        let patience = deadline.map_or(Duration::ZERO, |at| {
            at.saturating_duration_since(Instant::now())
        });
        let state = self.held.state();
        drop(
            self.held
                .changed
                .wait_timeout_while(state, patience, |state| !state.closed())
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.held.close();
        if let Some(writer) = self.writer.take() {
            // A writer that panicked has nothing left to write.
            let _ = writer.join();
        }
    }
}

/// The writer's body: writes each line as it comes, until the connection ends
/// or the client stops taking them, and says before an owed line how many
/// reports it dropped. The connection has ended once this returns.
fn write_lines(stream: &UnixStream, held: &Held) {
    while let Some((bytes, terminal)) = held.next() {
        let written = match &terminal {
            Some(terminal) => send_message(stream, &bytes, &[terminal.as_fd()]),
            None => send_message(stream, &bytes, &[]),
        };
        if written.is_err() {
            break;
        }
    }
    held.close();
}

/// A `dropped` event for the `count` reports dropped since the last.
fn dropped(count: usize) -> Vec<u8> {
    Event::not_taken("the connection", count as u64).line()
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
    ) -> io::Result<Handoff> {
        let handed = Arc::new(Wake::new()?);
        let (line, response) = mpsc::channel();
        let handoff = Handoff {
            line: Some(line),
            handed: Arc::clone(&handed),
        };
        std::thread::Builder::new()
            .name("fcage-exec-reports".to_string())
            .spawn(move || hand_on(&reports, &outbox, &id, &response, &handed))?;
        Ok(handoff)
    }
}

/// Where a session hands an exec's response to the thread handing on the
/// exec's reports, which writes it after the last of them.
///
/// Dropping it without a response tells the thread that none is owed: the
/// connection went, and the reports are handed on to nobody.
pub(super) struct Handoff {
    /// Where the response goes, until it has gone.
    line: Option<Sender<Vec<u8>>>,
    /// Sent once the response has gone, or none will.
    handed: Arc<Wake>,
}

impl Handoff {
    /// Hands `line` to the thread, or hands it back where the thread has gone.
    pub(super) fn send(mut self, line: Vec<u8>) -> Result<(), Vec<u8>> {
        let Some(sender) = self.line.take() else {
            return Err(line);
        };
        sender.send(line).map_err(|mpsc::SendError(line)| line)
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        // The sender goes first, so the thread the wake reaches finds the
        // response, or finds that none comes. As a field it would outlive this
        // body, and the thread could look while it still stood, and wait on.
        self.line = None;
        self.handed.send();
    }
}

/// The thread's body: hands on each report until they end, or until
/// [`LAST_REPORTS`] past the exec's end, and then writes the response.
///
/// The reports end once no process the exec's filter governs is left, which a
/// process it left behind holds off, and may hold off with a report always
/// waiting. The response is not held for either: once its time has come, what
/// the queue holds is handed on and no more.
///
/// It waits in one poll for a report, for the response `handed` says has been
/// handed over, for the connection's end and for the end of that time, so it
/// runs only when one of them has come. An exec that leaves a process behind
/// keeps the thread, and costs nothing more.
fn hand_on(
    reports: &Reports<SeccompReport>,
    outbox: &OutboxHandle,
    id: &Value,
    response: &Receiver<Vec<u8>>,
    handed: &Wake,
) {
    let mut owed = None;
    let mut until = None;
    let mut lingering = false;
    'handing: loop {
        // The hand-off is last, so that leaving it out once it is heard
        // shortens what is polled: nothing clears it.
        let mut fds = [
            PollFd::new(reports, PollFlags::IN),
            PollFd::new(outbox.ended(), PollFlags::IN),
            PollFd::new(handed, PollFlags::IN),
        ];
        let watched = if owed.is_none() { 3 } else { 2 };
        // A wait that fails hands on no more reports, and the response is
        // still written below.
        if poll::wait(&mut fds[..watched], until).is_err() {
            break;
        }
        if outbox.closed() {
            return;
        }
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
        // A few at a time, so the connection's end and the response's time
        // are looked at while reports keep coming. The poll says what is left.
        for _ in 0..BATCH {
            match reports.try_recv() {
                Ok(report) => outbox.offer(exec_event(&events::seccomp(&report), id)),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break 'handing,
            }
        }
        if until.is_some_and(|at| Instant::now() >= at) {
            lingering = hand_on_queued(reports, outbox, id);
            break;
        }
    }
    let dropped = reports.dropped();
    if dropped > 0 {
        let event = Event::queue_full("seccomp", "the seccomp filter", dropped);
        outbox.deliver(exec_event(&event, id));
    }
    if lingering {
        let event = Event::warning(LINGERING.to_string());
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

/// Hands on the reports the queue holds, at most as many as it has room for, and
/// answers whether more may still come.
fn hand_on_queued(reports: &Reports<SeccompReport>, outbox: &OutboxHandle, id: &Value) -> bool {
    /// The library's bound on the queue, which [`Reports`] states.
    const QUEUE: usize = 1024;
    for _ in 0..QUEUE {
        match reports.try_recv() {
            Ok(report) => outbox.offer(exec_event(&events::seccomp(&report), id)),
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;

    use ferroday_cage_testkit::{fd, pty, wait};
    use rustix::event::{PollFd, PollFlags, Timespec};
    use serde_json::json;

    use super::*;
    use crate::session::wire::{Framed, Reader};

    /// How long a test waits for any one thing a writer does.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// The two ends of a connection: the client's, and the session's.
    fn connection() -> (UnixStream, Arc<UnixStream>) {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        client
            .set_read_timeout(Some(PATIENCE))
            .expect("a read timeout");
        (client, Arc::new(server))
    }

    /// [`connection`], with the session's end filled, so the first thing its
    /// writer writes waits on the client. The client reads what filled it as
    /// blank lines.
    fn full_connection() -> (UnixStream, Arc<UnixStream>) {
        let (client, server) = connection();
        server.set_nonblocking(true).expect("the socket is filled");
        for chunk in [4096, 1] {
            while rustix::io::write(&*server, &vec![b'\n'; chunk]).is_ok() {}
        }
        server.set_nonblocking(false).expect("the writes block");
        (client, server)
    }

    /// The number each line the client reads carries, up to the connection's
    /// end, past the blank lines [`full_connection`] wrote.
    fn read_lines(client: UnixStream) -> Vec<String> {
        BufReader::new(client)
            .lines()
            .map(|line| line.expect("the client reads"))
            .filter(|line| !line.is_empty())
            .collect()
    }

    /// The next line the client reads that is not blank, with the descriptors
    /// its first byte carried.
    fn next_message(reader: &mut Reader, client: &UnixStream) -> (String, Vec<OwnedFd>) {
        loop {
            match reader.next(client).expect("the client reads") {
                Framed::Message(bytes, fds) if bytes.is_empty() => {
                    assert!(fds.is_empty(), "a blank line carried a descriptor");
                }
                Framed::Message(bytes, fds) => {
                    return (String::from_utf8(bytes).expect("a line of text"), fds);
                }
                Framed::Pending => assert!(
                    fd::readable_by(client, Instant::now() + PATIENCE),
                    "no line within {PATIENCE:?}"
                ),
                Framed::Closed => panic!("the connection ended"),
                Framed::Refused(why) => panic!("{why}"),
            }
        }
    }

    /// Whether the terminal `replica` is an end of has been hung up, which it
    /// is once no copy of its primary is open.
    fn hung_up(replica: &OwnedFd) -> bool {
        let mut fds = [PollFd::new(replica, PollFlags::empty())];
        rustix::event::poll(&mut fds, Some(&Timespec::default())).expect("the replica is polled");
        fds[0].revents().contains(PollFlags::HUP)
    }

    #[test]
    fn a_terminal_goes_with_its_lines_first_byte_and_the_sessions_copy_closes() {
        // Written where the line is made, and by the writer where a line is
        // ahead of it.
        for behind in [false, true] {
            let (client, server) = match behind {
                true => full_connection(),
                false => connection(),
            };
            let outbox = Outbox::start(&server).expect("the writer starts");
            if behind {
                outbox.deliver(b"0\n".to_vec());
                wait::until(PATIENCE, "the writer never took a line", || {
                    outbox.held.state().owed == 0
                });
            }
            let (primary, replica) = pty::pair(24, 80);
            let terminal = Pty::try_from(primary).expect("a primary becomes a Pty");
            outbox.deliver_with(b"started\n".to_vec(), terminal);
            outbox.deliver(b"after\n".to_vec());
            assert_eq!(
                outbox.held.state().lines.len(),
                if behind { 2 } else { 0 },
                "behind a line: {behind}"
            );

            let mut reader = Reader::default();
            if behind {
                assert_eq!(next_message(&mut reader, &client).0, "0");
            }
            let (line, mut fds) = next_message(&mut reader, &client);
            assert_eq!(line, "started");
            assert_eq!(fds.len(), 1, "behind a line: {behind}");
            let (line, after) = next_message(&mut reader, &client);
            assert_eq!(line, "after");
            assert!(after.is_empty(), "the next line carried a descriptor");

            // What arrived is the terminal's primary, and the client's is the
            // only copy left: closing it hangs the terminal up.
            let passed = Pty::try_from(fds.remove(0)).expect("the terminal's primary arrives");
            passed.resize(30, 100).expect("the primary resizes");
            let size = rustix::termios::tcgetwinsize(&replica).expect("the size is readable");
            assert_eq!((size.ws_row, size.ws_col), (30, 100));
            assert!(!hung_up(&replica));
            drop(passed);
            wait::until(PATIENCE, "the session kept a copy of the primary", || {
                hung_up(&replica)
            });
        }
    }

    #[test]
    fn a_terminal_its_connection_ends_before_writing_closes_with_it() {
        let (_client, server) = full_connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        outbox.deliver(b"0\n".to_vec());
        wait::until(PATIENCE, "the writer never took a line", || {
            outbox.held.state().owed == 0
        });
        let (primary, replica) = pty::pair(24, 80);
        let terminal = Pty::try_from(primary).expect("a primary becomes a Pty");
        outbox.deliver_with(b"started\n".to_vec(), terminal);
        assert!(!hung_up(&replica), "held with the line that carries it");
        drop(outbox);
        assert!(hung_up(&replica), "let go with the line");
    }

    #[test]
    fn an_owed_line_past_the_bound_ends_the_connection() {
        let (client, server) = full_connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        // The writer takes the first line and waits on the client, and holds
        // the next `MAX_UNWRITTEN`.
        outbox.deliver(b"0\n".to_vec());
        wait::until(PATIENCE, "the writer never took a line", || {
            outbox.held.state().owed == 0
        });
        for at in 1..=MAX_UNWRITTEN {
            outbox.deliver(format!("{at}\n").into_bytes());
        }
        assert!(!outbox.closed(), "ended within the bound");
        // From another thread's handle as from the session: the line is not
        // dropped on a connection that stays open.
        let handle = outbox.handle();
        handle.deliver(b"one too many\n".to_vec());
        assert!(outbox.closed() && handle.closed());
        let state = outbox.held.state();
        assert!(state.lines.is_empty(), "what it held is let go");
        drop(state);
        // The client, which still holds its end, reads the end.
        assert!(
            read_lines(client).is_empty(),
            "nothing past the end is written"
        );
    }

    #[test]
    fn a_client_whose_socket_takes_what_it_is_owed_is_never_taken_for_one_that_does_not_read() {
        // Far more at once than the writer holds, with no chance for the
        // writer to run between them that this waits for: the socket takes
        // them all, so none is held.
        let (client, server) = connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        for at in 0..40 {
            for n in 0..50 {
                outbox.deliver(format!("{at}-{n}\n").into_bytes());
            }
            assert_eq!(
                outbox.held.state().owed,
                0,
                "a line the socket takes is held"
            );
            for n in 0..50 {
                line.clear();
                reader.read_line(&mut line).expect("the client reads");
                assert_eq!(line, format!("{at}-{n}\n"));
            }
        }
        assert!(!outbox.closed());
    }

    #[test]
    fn a_line_is_written_at_once_only_where_nothing_is_ahead_of_it() {
        // No writer, so what is held stays held.
        let (client, server) = connection();
        let held = Held::new(&server).expect("a wake");
        let count = || held.state().lines.len();
        held.deliver(b"written\n".to_vec(), None);
        held.offer(b"a report\n".to_vec());
        assert_eq!(count(), 0, "a line the socket takes is held");
        // Behind what the writer is writing, behind a line that is held, and
        // behind the count of the reports dropped.
        held.state().writing = true;
        held.deliver(b"behind the writer\n".to_vec(), None);
        assert_eq!(count(), 1);
        held.state().writing = false;
        held.deliver(b"behind a line\n".to_vec(), None);
        held.offer(b"a report behind a line\n".to_vec());
        assert_eq!(count(), 3);
        held.state().lines.clear();
        held.state().dropped = 1;
        held.deliver(b"behind a count\n".to_vec(), None);
        assert_eq!(count(), 1);
        held.close();
        assert_eq!(read_lines(client), ["written", "a report"]);
    }

    #[test]
    fn a_line_the_socket_takes_in_part_is_finished_before_the_next() {
        let (client, server) = connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        // Longer than the socket holds, so its rest is the writer's.
        let long = "l".repeat(MAX_UNWRITTEN_BYTES / 2);
        outbox.deliver(format!("{long}\n").into_bytes());
        outbox.deliver(b"next\n".to_vec());
        outbox.end();
        let lines = read_lines(client);
        assert_eq!(lines.len(), 2);
        assert!(lines[0] == long, "the long line is whole");
        assert_eq!(lines[1], "next");
    }

    #[test]
    fn a_count_of_dropped_reports_waits_for_the_rest_of_a_line_begun() {
        // No writer, so what is held stays held.
        let (_client, server) = connection();
        let held = Held::new(&server).expect("a wake");
        let mut long = vec![b'l'; MAX_UNWRITTEN_BYTES / 2];
        long.push(b'\n');
        held.deliver(long, None);
        // Behind the rest of that line, the reports fill their bound and one
        // more is dropped.
        for _ in 0..=QUEUED_REPORTS {
            held.offer(b"report\n".to_vec());
        }
        let mut state = held.state();
        assert_eq!(state.dropped, 1);
        let (rest, _) = state.next().expect("the rest of the line");
        assert!(
            rest.starts_with(b"l") && rest.ends_with(b"l\n"),
            "another line was written inside the one begun: {:?}",
            String::from_utf8_lossy(&rest[..rest.len().min(80)])
        );
        for _ in 0..QUEUED_REPORTS {
            assert_eq!(state.next().expect("a report").0, b"report\n");
        }
        let (count, _) = state.next().expect("the count");
        assert!(count.starts_with(b"{\"event\":\"dropped\""));
        assert!(state.next().is_none());
    }

    #[test]
    fn owed_lines_past_the_bound_in_bytes_end_the_connection() {
        let (_client, server) = full_connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        outbox.deliver(b"0\n".to_vec());
        wait::until(PATIENCE, "the writer never took a line", || {
            outbox.held.state().owed == 0
        });
        for _ in 0..4 {
            outbox.deliver(vec![b'x'; MAX_UNWRITTEN_BYTES / 4]);
        }
        assert!(!outbox.closed(), "ended within the bound");
        outbox.deliver(b"x".to_vec());
        assert!(outbox.closed());
    }

    #[test]
    fn a_client_that_takes_nothing_does_not_hold_up_the_end_of_its_connection() {
        let (client, server) = full_connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        outbox.deliver(b"0\n".to_vec());
        wait::until(PATIENCE, "the writer never took a line", || {
            outbox.held.state().owed == 0
        });
        let (ended, has_ended) = mpsc::channel();
        std::thread::spawn(move || {
            drop(outbox);
            let _ = ended.send(());
        });
        has_ended
            .recv_timeout(PATIENCE)
            .expect("the writer is joined while its client takes nothing");
        // The writer's hold on the socket went with it.
        assert_eq!(Arc::strong_count(&server), 1);
        drop(client);
    }

    #[test]
    fn an_ending_connection_writes_what_it_is_owed_and_what_its_handles_still_hand_over() {
        let (client, server) = connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        let handle = outbox.handle();
        outbox.deliver(b"1\n".to_vec());
        outbox.end();
        let mut line = [0; 2];
        (&client)
            .read_exact(&mut line)
            .expect("the first line is read");
        assert_eq!(&line, b"1\n");
        // Everything held is written, and the handle may still hand over an
        // exec's response, so no end follows.
        assert!(
            !ferroday_cage_testkit::fd::readable_by(
                &client,
                Instant::now() + Duration::from_millis(200)
            ),
            "the connection ended with a handle still held"
        );
        handle.deliver(b"2\n".to_vec());
        drop(handle);
        assert_eq!(read_lines(client), ["2"]);
        wait::until(PATIENCE, "the connection never ended", || outbox.closed());
    }

    #[test]
    fn a_client_that_has_gone_ends_its_connection() {
        let (client, server) = connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        // Shut rather than dropped: a test beside this one that forks copies
        // the descriptor into its child until the child executes, and the
        // write fails only once no copy is left, where a shutdown fails it at
        // once.
        client
            .shutdown(Shutdown::Both)
            .expect("the client's side shuts");
        drop(client);
        outbox.deliver(b"1\n".to_vec());
        wait::until(
            PATIENCE,
            "the failed write never ended the connection",
            || outbox.closed(),
        );
    }

    #[test]
    fn reports_are_held_to_their_bound_and_the_rest_counted_whatever_thread_makes_them() {
        const THREADS: usize = 8;
        const EACH: usize = 100;
        let (client, server) = full_connection();
        let outbox = Outbox::start(&server).expect("the writer starts");
        outbox.deliver(b"0\n".to_vec());
        wait::until(PATIENCE, "the writer never took a line", || {
            outbox.held.state().owed == 0
        });
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                let handle = outbox.handle();
                scope.spawn(move || {
                    for _ in 0..EACH {
                        handle.offer(b"report\n".to_vec());
                    }
                });
            }
        });
        let state = outbox.held.state();
        assert_eq!(state.reports, QUEUED_REPORTS);
        assert_eq!(state.dropped, THREADS * EACH - QUEUED_REPORTS);
        drop(state);
        // A line the client is owed is behind the reports held, and behind the
        // count of those that were not.
        outbox.deliver(b"last\n".to_vec());
        outbox.end();
        let mut lines = read_lines(client);
        assert_eq!(lines.pop().as_deref(), Some("last"));
        let count: Value =
            serde_json::from_str(&lines.pop().expect("a count")).expect("an event is JSON");
        assert_eq!(count["event"], "dropped");
        assert_eq!(count["count"], json!(THREADS * EACH - QUEUED_REPORTS));
        assert_eq!(lines.len(), 1 + QUEUED_REPORTS, "{lines:?}");
    }
}
