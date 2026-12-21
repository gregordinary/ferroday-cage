//! `fcage --serve`: a sandbox held for a session, and the further commands the
//! programs that connect to its socket run in it.
//!
//! The server starts the sandbox with no command of its own, as the library's
//! `Cage::start` does, and attaches what a launch attaches. It then listens on
//! a unix socket at the path `--serve` names. Each connection is a program
//! asking for commands, and each command it asks for is the library's
//! `Running::exec`, confined as the sandbox's launch confines a command.
//!
//! # The socket, and who may use it
//!
//! The socket is created with mode 0600 in a directory the caller's user owns
//! and that neither its group nor others can write, so no other user reaches
//! it, and nothing replaces it. A path that already exists is refused, and the
//! server removes the socket it made once it is done.
//!
//! A sandbox's processes carry the caller's uid and gid, so neither tells them
//! apart from the caller's own. Their user namespace does: every connection is
//! asked where its peer runs, through the library's
//! `host::peer_in_own_user_namespace`, and a peer in any namespace but the
//! server's own is refused before anything it sent is read. A sandbox's
//! command reaches the socket only where a bind exposes its directory and the
//! sandbox's Landlock rules let it connect to a socket it did not create.
//!
//! `fcage --exec` asks the same of the server before it passes it anything: the
//! process that listens is its own user's, and in its own user namespace.
//!
//! # The protocol
//!
//! Each message is one JSON object on a line of its own, as the event stream
//! writes them:
//!
//! - **A request**, from the client: `{"id": 1, "method": "exec", "params":
//!   {...}}`, its `id` a number or a string.
//! - **A response**, one to each request: `{"id": 1, "result": {...}}`, or
//!   `{"id": 1, "error": {"code": ..., "text": ...}}` with the members the code
//!   names.
//! - **An event** of an exec's, the event stream's vocabulary, with an `exec`
//!   member naming the request that started it.
//!
//! The methods are `hello`, answered with the protocol version; `exec`, which
//! runs a command and answers with how it ended once it has; `signal`, which
//! delivers a signal to the connection's exec; and `stop`, which ends the
//! session and answers once the sandbox has ended. A connection runs one exec
//! at a time and has one `stop` waiting, and refuses another of either as
//! `busy`. Its close ends the exec it is running.
//!
//! An `exec` with a `terminal` member runs on a pseudoterminal of its own, the
//! library's `Running::exec_terminal`, allocated in the sandbox at the size the
//! member states. The terminal is the command's three streams, so the request
//! passes none. The server hands the terminal's primary to the client on the
//! exec's `started` event and keeps no copy: the client relays its own
//! terminal to it, sets its window size, and hangs it up by closing it.
//!
//! Descriptors travel with a message's first byte, as sd-varlink's rule has
//! them: an `exec` that passes its streams sends them attached to the first
//! byte of its request, and a terminal exec's `started` carries the primary on
//! its own. The server reads each message's first byte alone and
//! the rest of it apart, peeking ahead to its newline so it never reads into
//! the next, and a descriptor that arrives anywhere but the first byte is a
//! protocol error that closes the connection. The kernel stops a read after the
//! data a descriptor came with, which is what lets the first byte's read take
//! that message's descriptors and nothing else.
//!
//! A descriptor is handed to the command as it is, so the server takes one of
//! the kinds a launch hands over, a pipe, a socket or a character device, and
//! refuses a file, which the command could reopen through `/proc/self/fd` with
//! more access than the descriptor carries. A client relays a file through a
//! pipe of its own, as a launch does.
//!
//! # Threads
//!
//! The library's handles stay on the thread that made them, so one thread
//! holds the sandbox's handle and every exec's, and waits on all of them, the
//! listening socket and the connections in one poll. Each connection has a
//! thread of its own that writes what its socket does not take at once, so a
//! client that stops reading holds up only what is written to it. An exec whose
//! seccomp filter reports its refusals has a thread handing them on.
//!
//! One call holds the thread up: starting an exec, which returns once the
//! command is executing. A process of the sandbox can stop the command before
//! its exec, where the signal scope does not keep it from signaling, and the
//! library then fails the start after ten seconds. That is the longest a
//! deadline, a signal that ends the session, or another client waits.
//!
//! # Bounds
//!
//! A client is bounded in what it can make the session hold, whatever it
//! sends and however little it reads:
//!
//! - The session serves at most [`MAX_CONNECTIONS`] connections at once,
//!   counting one whose client has gone until the exec it was running has
//!   ended. A connection past that is answered with the error
//!   `too-many-connections`, its `id` null, and closed. The first is reported,
//!   and later ones are not until a connection is taken again.
//! - A message is at most eight mebibytes, with at most three descriptors on
//!   its first byte, and a request's `id` is a number, or a string of at most
//!   256 bytes.
//! - Past what a connection's socket takes, the session holds at most 256
//!   messages its client has not read, and at most a mebibyte of them. It drops
//!   none: one that would pass either bound ends the connection instead, and
//!   with it the exec it is running. An exec's seccomp reports are events it may
//!   drop, held to 64, and a `dropped` event says how many it dropped.
//! - A connection's requests are served a few at a time, and the connections
//!   waiting to be taken as well, so no client holds up another, or a deadline,
//!   by sending without end.
//!
//! A connection that ends gives back its thread, its socket and what it held
//! at once, whatever its client does with its own end of the socket. One whose
//! client broke the protocol is first given [`LAST_WORDS`] to take the error
//! saying so. One whose client has shut its sending side ends once the client
//! has taken everything it is owed.

mod outbox;
mod protocol;
mod socket;
mod wire;

pub(crate) use protocol::{Disposition, ExecParams, TerminalParams, line};
pub(crate) use socket::{Place, open_directory, open_until_closed, place, socket_in};
pub(crate) use wire::{Framed, Reader, send_message};

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use ferroday_cage::relay::{Escalation, Signals};
use ferroday_cage::{ExitStatus, Running};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::SendFlags;
use rustix::process::Signal;
use serde_json::{Value, json};

use crate::events::{self, EndReason, Event, Fault};
use crate::output::Reporter;
use outbox::{ExecReports, Outbox};
use protocol::{Asked, Refusal, Request, SignalParams, exec_event, result};

/// How long a session's end waits, for every connection at once, for the
/// writers to deliver what they hold before giving up on a client that does
/// not read, and how long a client that broke the protocol has to take the
/// error saying so.
const LAST_WORDS: Duration = Duration::from_secs(2);

/// The most connections the session serves at once, and so the most commands
/// it runs at once, counting a connection whose client has gone until the exec
/// it was running has ended.
///
/// It bounds the threads and the memory a session's clients make it hold, and
/// the descriptors: a connection holds its socket, the exec it runs holds seven
/// more, its seccomp reports' included, and a message whose first byte has
/// arrived holds the three descriptors that byte carried until the rest of it
/// does, eleven each and 759 at the bound.
///
/// It does not keep the session within `fcage`'s limit on descriptors, the soft
/// `RLIMIT_NOFILE` it was started with, usually 1024. Everything else `fcage`
/// holds counts against the same limit and is bounded apart: a forward holds up
/// to 257 at its own bound, and the network stack one for each flow it
/// carries. A session that also forwards or carries flows can meet the limit
/// before it serves this many. A connection it cannot then take stays queued
/// and is asked for again after [`ACCEPT_BACKOFF`], the first such failure
/// reported, and an exec it cannot start fails. `fcage` leaves the limit as it
/// found it, since every process of the sandbox inherits it, and a command that
/// sweeps or sizes its descriptors by the limit would pay for a raise it never
/// asked for; the guide's chapter on driving `fcage` from a program says to
/// raise it for a busy session.
const MAX_CONNECTIONS: usize = 69;

/// Written out as 69 in `--serve`'s help, in the crate's README and in the
/// guide's chapter on driving `fcage` from a program.
const _: () = assert!(MAX_CONNECTIONS == 69);

/// The most connections taken, and the most requests of one connection's
/// served, on one wakeup, so the others, and the deadlines, are served between
/// them.
const BATCH: usize = 32;

/// How long the listener sits out of the poll after an accept failed for a
/// reason of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the session until the host recovers.
/// A forward's figure for its own listener.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// The signals that end a session. Each is blocked and read as data, as the
/// relay reads them; the others of the relay's set are dropped.
const ENDING_SIGNALS: [Signal; 4] = [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT];

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// What a session holds while it serves.
pub struct Session<'a> {
    /// The sandbox's handle.
    sandbox: Running<'static>,
    /// The socket's listener, until the session begins to end, when closing
    /// it refuses every connection after.
    listener: Option<UnixListener>,
    /// When a listener sitting out an accept failure is polled again; `None`
    /// while it is polled.
    listener_resumes: Option<Instant>,
    /// Whether a connection could not be taken, or was one too many, since the
    /// last one was taken. Only the first of a run of them is reported.
    refusing: bool,
    /// The signals that end the session, read as data.
    signals: &'a Signals,
    /// `--serve-until-closed`'s input, until it ends.
    until_closed: Option<File>,
    /// Where the server's own reports go: the run's event stream or standard
    /// error, through a thread that never holds up the session.
    reporter: Reporter,
    /// The connections, in the order they came.
    connections: Vec<Connection>,
    /// The grace between an exec's termination and its kill, unless the exec
    /// names its own, and the session's at its end.
    kill_after: Duration,
    /// Whether an exec looks a bare command name up on `PATH` unless it says.
    path_lookup: bool,
    /// Why the session is ending, once it is, and the escalation that ends the
    /// sandbox.
    ending: Option<(EndReason, Escalation)>,
    /// The sandbox's outcome, once its handle has collected it.
    ended: Option<ExitStatus>,
}

/// One client's connection.
struct Connection {
    /// The client, until it has gone, its socket closed both ways, or must be
    /// taken for gone: its exec is then ended, with no one left to answer, and
    /// the connection holds nothing else.
    client: Option<Client>,
    /// The exec it is running, if any.
    flight: Option<Flight>,
}

/// What a connection holds of its client.
struct Client {
    /// The socket.
    stream: Arc<UnixStream>,
    /// What it has sent of the message being read.
    reader: Reader,
    /// What is written to it.
    outbox: Outbox,
    /// Whether its requests are still read: not once the client has shut its
    /// side, or broken the protocol.
    reading: bool,
    /// When a client that broke the protocol is taken for gone, whatever of
    /// the error saying so it has not taken by then.
    last_words: Option<Instant>,
    /// The `stop` request it made, answered once the sandbox has ended.
    stop: Option<Value>,
}

/// An exec in flight on a connection.
struct Flight {
    /// The request that started it.
    id: Value,
    /// Its handle.
    running: Running<'static>,
    /// Its timeout, and the termination and kill that follow, or the ones its
    /// connection's close begins.
    escalation: Escalation,
    /// The grace between its termination and its kill.
    kill_after: Duration,
    /// The thread handing on its seccomp reports, where the exec makes them,
    /// which writes the response after the last of them.
    reports: Option<Sender<Vec<u8>>>,
}

/// What one of the poll's slots watches.
#[derive(Clone, Copy)]
enum Slot {
    Signals,
    Sandbox,
    Listener,
    UntilClosed,
    Connection(usize),
    Flight(usize),
}

impl<'a> Session<'a> {
    /// A session serving `sandbox` to the connections `listener` takes.
    pub fn new(
        sandbox: Running<'static>,
        listener: UnixListener,
        signals: &'a Signals,
        until_closed: Option<File>,
        reporter: Reporter,
        kill_after: Duration,
        path_lookup: bool,
    ) -> Session<'a> {
        Session {
            sandbox,
            listener: Some(listener),
            listener_resumes: None,
            refusing: false,
            signals,
            until_closed,
            reporter,
            connections: Vec::new(),
            kill_after,
            path_lookup,
            ending: None,
            ended: None,
        }
    }

    /// Serves until the session ends, and answers why it did. Each exec still
    /// running when the sandbox ends is answered, and each connection's writer
    /// given [`LAST_WORDS`] to deliver what it holds.
    pub fn run(mut self) -> Result<EndReason, Fault> {
        while !self.finished() {
            for slot in self.wait()? {
                self.serve(slot);
            }
            self.expire();
            self.sweep();
        }
        // The sandbox's end begins the session's where nothing else had, so a
        // finished session is always ending.
        let reason = self
            .ending
            .as_ref()
            .map_or(EndReason::Stop, |(reason, _)| *reason);
        let deadline = Instant::now().checked_add(LAST_WORDS);
        let mut clients: Vec<Client> = std::mem::take(&mut self.connections)
            .into_iter()
            .filter_map(|connection| connection.client)
            .collect();
        for client in &mut clients {
            if let Some(id) = client.stop.take() {
                client.outbox.deliver(result(&id, json!({})));
            }
            client.outbox.end();
        }
        for client in clients {
            client.outbox.finish(deadline);
        }
        Ok(reason)
    }

    /// Whether the session is done: the sandbox has ended and every exec has
    /// been collected.
    fn finished(&self) -> bool {
        self.ended.is_some()
            && self
                .connections
                .iter()
                .all(|connection| connection.flight.is_none())
    }

    /// Waits until something the session holds is ready, or its next
    /// deadline, and answers what is ready.
    fn wait(&self) -> Result<Vec<Slot>, Fault> {
        let mut slots = vec![Slot::Signals];
        let mut fds = vec![PollFd::new(self.signals, PollFlags::IN)];
        if self.ended.is_none() {
            slots.push(Slot::Sandbox);
            fds.push(PollFd::new(&self.sandbox, PollFlags::IN));
        }
        if let Some(input) = &self.until_closed {
            slots.push(Slot::UntilClosed);
            fds.push(PollFd::new(input, PollFlags::IN));
        }
        for (index, connection) in self.connections.iter().enumerate() {
            // A connection no longer read is still watched for its close,
            // which `poll` reports whatever was asked; one already gone is
            // watched for nothing.
            if let Some(client) = &connection.client {
                let interest = match client.reading {
                    true => PollFlags::IN,
                    false => PollFlags::empty(),
                };
                slots.push(Slot::Connection(index));
                fds.push(PollFd::new(&*client.stream, interest));
            }
            if let Some(flight) = &connection.flight {
                slots.push(Slot::Flight(index));
                fds.push(PollFd::new(&flight.running, PollFlags::IN));
            }
        }
        // Last, so the connections that have ended give their places back
        // before another is taken.
        if let Some(listener) = &self.listener
            && self.listener_resumes.is_none()
        {
            slots.push(Slot::Listener);
            fds.push(PollFd::new(listener, PollFlags::IN));
        }
        // The library states a `poll` timeout with its own `poll::timeout`,
        // which is private to it; over the public API a remainder a `Timespec`
        // cannot hold is no timeout at all, as the forwards read one.
        let timeout = self
            .next_deadline()
            .map(|at| at.saturating_duration_since(Instant::now()))
            .and_then(|left| Timespec::try_from(left).ok());
        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => {
                return Err(Fault::doing(
                    "fcage",
                    "waiting on the session",
                    &io::Error::from(errno),
                ));
            }
        }
        Ok(slots
            .into_iter()
            .zip(&fds)
            .filter(|(_, fd)| !fd.revents().is_empty())
            .map(|(slot, _)| slot)
            .collect())
    }

    /// The soonest deadline: an escalation's, a client's last words', or the
    /// listener's return to the poll.
    fn next_deadline(&self) -> Option<Instant> {
        let session = self
            .ending
            .as_ref()
            .and_then(|(_, escalation)| escalation.deadline())
            .filter(|_| self.ended.is_none());
        let flights = self
            .connections
            .iter()
            .filter_map(|connection| connection.flight.as_ref())
            .filter_map(|flight| flight.escalation.deadline());
        self.connections
            .iter()
            .filter_map(|connection| connection.client.as_ref()?.last_words)
            .chain(flights)
            .chain(session)
            .chain(self.listener_resumes)
            .min()
    }

    /// Serves what `slot` says is ready.
    fn serve(&mut self, slot: Slot) {
        match slot {
            Slot::Signals => self.take_signals(),
            Slot::Sandbox => self.collect_sandbox(),
            Slot::Listener => {
                self.sweep();
                self.accept();
            }
            Slot::UntilClosed => self.read_until_closed(),
            Slot::Connection(index) => self.read(index),
            Slot::Flight(index) => self.collect(index),
        }
    }

    /// Reads the signals that arrived. The first that ends a session ends
    /// this one; a further one, while it ends, kills the sandbox at once.
    fn take_signals(&mut self) {
        loop {
            let signal = match self.signals.read() {
                Ok(Some(signal)) => signal,
                Ok(None) => return,
                Err(error) => {
                    self.say_failed("reading the signals that end the session", &error);
                    return;
                }
            };
            if !ENDING_SIGNALS
                .iter()
                .any(|ending| ending.as_raw() == signal)
            {
                continue;
            }
            match self.ending {
                None => self.begin_ending(EndReason::Signal(signal)),
                Some(_) if self.ended.is_none() => {
                    if let Err(error) = self.sandbox.kill() {
                        self.say_failed("killing the sandbox", &error);
                    }
                }
                Some(_) => {}
            }
        }
    }

    /// Begins the session's end: no further connection is taken, and the
    /// sandbox is asked to end, `SIGTERM` to every process of it, and killed
    /// past the grace.
    fn begin_ending(&mut self, reason: EndReason) {
        if self.ending.is_some() {
            return;
        }
        self.listener = None;
        let mut escalation = Escalation::new(Some(Duration::ZERO), self.kill_after);
        if self.ended.is_none()
            && let Err(error) = escalation.expire(&mut self.sandbox)
        {
            self.say_failed("asking the sandbox to end", &error);
        }
        self.ending = Some((reason, escalation));
    }

    /// Collects the sandbox's outcome, where it has one: the sandbox has
    /// ended, and the session ends with it.
    fn collect_sandbox(&mut self) {
        match self.sandbox.try_wait() {
            Ok(Some(status)) => {
                self.ended = Some(status);
                if self.ending.is_none() {
                    self.begin_ending(EndReason::SandboxEnded(status));
                }
            }
            Ok(None) => {}
            Err(error) => {
                // The outcome is lost; the sandbox is ended and taken for it.
                self.say_failed("collecting the sandbox's end", &error);
                if let Err(error) = self.sandbox.kill() {
                    self.say_failed("killing the sandbox", &error);
                }
                let status = ExitStatus::signaled(Signal::KILL.as_raw());
                self.ended = Some(status);
                if self.ending.is_none() {
                    self.begin_ending(EndReason::SandboxEnded(status));
                }
            }
        }
    }

    /// Reads `--serve-until-closed`'s input, whose end ends the session.
    ///
    /// One read to a wakeup, whose bytes are dropped. The poll reports what is
    /// left, so an input that never runs dry holds up neither a signal, a
    /// deadline nor a request.
    fn read_until_closed(&mut self) {
        let Some(input) = self.until_closed.as_mut() else {
            return;
        };
        match input.read(&mut [0u8; 4096]) {
            Ok(0) => {}
            Ok(_) => return,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                return;
            }
            Err(error) => self.say_failed(
                "reading --serve-until-closed's input, which then ends the session",
                &error,
            ),
        }
        self.until_closed = None;
        self.begin_ending(EndReason::Closed);
    }

    /// Reports a failure the session goes on past.
    fn say_failed(&self, doing: &str, error: &(dyn std::error::Error + 'static)) {
        self.reporter.report(format_args!(
            "fcage: {doing}: {}",
            ferroday_cage::ErrorChain::new(error)
        ));
    }

    /// Takes the connections waiting, each only where its peer runs in the
    /// server's own user namespace, and where the session serves fewer than
    /// [`MAX_CONNECTIONS`].
    fn accept(&mut self) {
        for _ in 0..BATCH {
            let Some(listener) = &self.listener else {
                return;
            };
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // A connection that went before it was taken, or a limit on
                // descriptors, which the listener's return to the poll asks
                // again about.
                Err(error) => {
                    self.listener_resumes = Instant::now().checked_add(ACCEPT_BACKOFF);
                    if !std::mem::replace(&mut self.refusing, true) {
                        self.say_failed("taking a connection", &error);
                    }
                    return;
                }
            };
            match ferroday_cage::host::peer_in_own_user_namespace(&stream) {
                Ok(true) => {}
                answer => {
                    let (text, why) = match &answer {
                        Ok(_) => (
                            "the session serves only processes of its own user namespace; a \
                             sandbox's process is refused",
                            "it runs in another user namespace, as a sandbox's process does"
                                .to_string(),
                        ),
                        Err(error) => (
                            "the session cannot tell where this process runs, and serves only \
                             processes it can place",
                            format!(
                                "its user namespace cannot be read: {}",
                                ferroday_cage::ErrorChain::new(error)
                            ),
                        ),
                    };
                    turn_away(&stream, Refusal::new("peer-refused", text.to_string()));
                    self.reporter
                        .report(format_args!("fcage: refused a connection: {why}"));
                    continue;
                }
            }
            if self.connections.len() >= MAX_CONNECTIONS {
                turn_away(
                    &stream,
                    Refusal::new(
                        "too-many-connections",
                        format!(
                            "the session serves {MAX_CONNECTIONS} connections at once, and has \
                             that many"
                        ),
                    ),
                );
                if !std::mem::replace(&mut self.refusing, true) {
                    self.reporter.report(format_args!(
                        "fcage: refused a connection past the {MAX_CONNECTIONS} served at once; \
                         any further one is refused without a report until one is taken"
                    ));
                }
                continue;
            }
            let stream = Arc::new(stream);
            match Outbox::start(&stream) {
                Ok(outbox) => {
                    self.refusing = false;
                    self.connections.push(Connection {
                        client: Some(Client {
                            stream,
                            reader: Reader::default(),
                            outbox,
                            reading: true,
                            last_words: None,
                            stop: None,
                        }),
                        flight: None,
                    });
                }
                Err(error) => {
                    self.say_failed("starting the thread that writes to a connection", &error);
                }
            }
        }
    }

    /// Reads the requests connection `index` has sent, up to [`BATCH`] of
    /// them, and serves each. The poll reports what is left.
    fn read(&mut self, index: usize) {
        for _ in 0..BATCH {
            let Some(client) = &mut self.connections[index].client else {
                return;
            };
            // Watched for its close alone, which `poll` reports as a hangup:
            // the client's, or the writer's, once everything is written or the
            // client takes nothing more.
            if !client.reading || client.outbox.closed() {
                if peer_has_gone(&client.stream) {
                    self.lose(index);
                }
                return;
            }
            match client.reader.next(&client.stream) {
                Ok(Framed::Message(message, fds)) => self.request(index, &message, fds),
                Ok(Framed::Pending) => {
                    if peer_has_gone(&client.stream) {
                        self.lose(index);
                    }
                    return;
                }
                // The client shut its side: no further request comes, and
                // what it asked for is still answered.
                Ok(Framed::Closed) => {
                    client.reading = false;
                    if peer_has_gone(&client.stream) {
                        self.lose(index);
                    }
                    return;
                }
                Ok(Framed::Refused(why)) => {
                    let refusal = Refusal::new("protocol", why.to_string());
                    client.outbox.deliver(refusal.response(&Value::Null));
                    self.give_up(index);
                    return;
                }
                Err(_) => {
                    self.lose(index);
                    return;
                }
            }
        }
    }

    /// Gives up on connection `index`'s client, which broke the protocol:
    /// nothing more is read from it, its exec is ended, and the connection
    /// ends once the client has taken what it is owed, or at the end of its
    /// [`LAST_WORDS`].
    fn give_up(&mut self, index: usize) {
        if let Some(client) = &mut self.connections[index].client {
            client.reading = false;
            client.stop = None;
            client.last_words = Instant::now().checked_add(LAST_WORDS);
            client.outbox.end();
            self.end_exec(index);
        }
    }

    /// Takes connection `index`'s client for gone: the connection gives back
    /// all it held of it, and its exec is ended, where giving up on the client
    /// had not ended it.
    fn lose(&mut self, index: usize) {
        if let Some(client) = self.connections[index].client.take()
            && client.last_words.is_none()
        {
            self.end_exec(index);
        }
    }

    /// Ends the exec connection `index` is running, `SIGTERM` and then a kill
    /// past the grace, with no one left to answer.
    fn end_exec(&mut self, index: usize) {
        let Some(flight) = &mut self.connections[index].flight else {
            return;
        };
        flight.reports = None;
        flight.escalation = Escalation::new(Some(Duration::ZERO), flight.kill_after);
        if let Err(error) = flight.escalation.expire(&mut flight.running) {
            self.say_failed("ending the exec of a connection that ended", &error);
        }
    }

    /// Serves one request of connection `index`'s, with the descriptors its
    /// first byte carried.
    fn request(&mut self, index: usize, message: &[u8], fds: Vec<OwnedFd>) {
        if message.iter().all(u8::is_ascii_whitespace) && fds.is_empty() {
            return;
        }
        let request = match Request::parse(message) {
            Ok(request) => request,
            Err((id, refusal)) => {
                self.answer(index, refusal.response(&id));
                return;
            }
        };
        let answer = match request.method.as_str() {
            "hello" => request.no_params().map(|()| {
                result(
                    &request.id,
                    json!({"protocol": events::PROTOCOL, "fcage": env!("CARGO_PKG_VERSION")}),
                )
            }),
            "exec" => match self.exec(index, &request, fds) {
                // Answered once it ends.
                Ok(()) => return,
                Err(refusal) => Err(refusal),
            },
            "signal" => self.signal(index, &request),
            "stop" => match self.stop(index, &request) {
                // Answered once the sandbox has ended.
                Ok(()) => return,
                Err(refusal) => Err(refusal),
            },
            other => Err(Refusal::new(
                "method-not-found",
                format!(
                    "no method is named {other:?}; the methods are hello, exec, signal and stop"
                ),
            )),
        };
        let line = answer.unwrap_or_else(|refusal| refusal.response(&request.id));
        self.answer(index, line);
    }

    /// Hands a line its client is owed to connection `index`'s writer, where
    /// there is a client to read it. A client the session has given up on is
    /// owed nothing more.
    fn answer(&self, index: usize, line: Vec<u8>) {
        if let Some(client) = &self.connections[index].client
            && client.last_words.is_none()
        {
            client.outbox.deliver(line);
        }
    }

    /// Begins the session's end for connection `index`, whose one `stop` the
    /// request is.
    fn stop(&mut self, index: usize, request: &Request) -> Result<(), Refusal> {
        request.no_params()?;
        if let Some(client) = &mut self.connections[index].client {
            if client.stop.is_some() {
                return Err(Refusal::new(
                    "busy",
                    "the connection has a stop waiting already, which is answered once the \
                     sandbox has ended"
                        .to_string(),
                ));
            }
            client.stop = Some(request.id.clone());
        }
        self.begin_ending(EndReason::Stop);
        Ok(())
    }

    /// Starts the exec `request` asks for on connection `index`, with `fds`
    /// as the streams it passes.
    fn exec(&mut self, index: usize, request: &Request, fds: Vec<OwnedFd>) -> Result<(), Refusal> {
        if self.connections[index].flight.is_some() {
            return Err(Refusal::new(
                "busy",
                "the connection runs an exec already; a connection runs one at a time".to_string(),
            ));
        }
        if self.ending.is_some() {
            return Err(match self.ended {
                Some(_) => Refusal::new("sandbox-ended", "the sandbox has ended".to_string()),
                None => Refusal::new("ending", "the session is ending".to_string()),
            });
        }
        let params: ExecParams = request.params_as()?;
        let Asked {
            exec,
            terminal,
            timeout,
            kill_after,
        } = params.into_exec(fds, self.path_lookup, self.kill_after)?;
        let started = match &terminal {
            None => self.sandbox.exec(&exec).map(|running| (running, None)),
            Some(terminal) => self
                .sandbox
                .exec_terminal(&exec, terminal)
                .map(|(running, pty)| (running, Some(pty))),
        };
        let (mut running, pty) = started.map_err(|error| {
            let fault = Fault::of_cage(&error);
            Refusal::of_fault(fault).with("shell-code", json!(error.shell_code()))
        })?;
        let started = exec_event(&Event::started(running.pid()), &request.id);
        match pty {
            None => self.answer(index, started),
            // The primary goes to the client with the event, and the session
            // keeps no copy of it. Where no client is left to take it, it
            // closes here, which hangs the terminal up.
            Some(pty) => {
                if let Some(client) = &self.connections[index].client
                    && client.last_words.is_none()
                {
                    client.outbox.deliver_with(started, pty);
                }
            }
        }
        let reports = self.hand_on_reports(index, &mut running, &request.id);
        self.connections[index].flight = Some(Flight {
            id: request.id.clone(),
            running,
            escalation: Escalation::new(timeout, kill_after),
            kill_after,
            reports,
        });
        Ok(())
    }

    /// Starts handing connection `index`'s client the seccomp reports of the
    /// exec `id` started, where the exec makes them, and answers where its
    /// response goes then.
    fn hand_on_reports(
        &self,
        index: usize,
        running: &mut Running<'static>,
        id: &Value,
    ) -> Option<Sender<Vec<u8>>> {
        let client = self.connections[index].client.as_ref()?;
        let reports = running.take_seccomp_reports()?;
        match ExecReports::start(reports, client.outbox.handle(), id.clone()) {
            Ok(handoff) => Some(handoff),
            Err(error) => {
                self.say_failed(
                    "starting the thread that hands on an exec's seccomp reports",
                    &error,
                );
                None
            }
        }
    }

    /// Delivers the signal `request` names to the exec it names, which must be
    /// the one connection `index` runs, and answers once it is sent.
    ///
    /// An exec that has ended is no longer the connection's, so a signal that
    /// crosses its end is refused as one naming no exec, which a client takes
    /// as the exec's end it is about to read.
    fn signal(&mut self, index: usize, request: &Request) -> Result<Vec<u8>, Refusal> {
        let params: SignalParams = request.params_as()?;
        let flight = self.connections[index]
            .flight
            .as_mut()
            .filter(|flight| flight.id == params.exec)
            .ok_or_else(|| {
                Refusal::new(
                    "no-such-exec",
                    format!(
                        "the connection runs no exec that request {} started",
                        params.exec
                    ),
                )
            })?;
        match flight.running.signal(params.signal) {
            Ok(()) => Ok(result(&request.id, json!({}))),
            Err(ferroday_cage::Error::Signal { source, .. })
                if source.raw_os_error() == Some(Errno::INVAL.raw_os_error()) =>
            {
                Err(Refusal::new(
                    "invalid-params",
                    format!(
                        "signal {} names none of the signals the kernel names, and a \
                         real-time signal is refused",
                        params.signal
                    ),
                ))
            }
            Err(error) => Err(Refusal::of_fault(Fault::of_cage(&error))),
        }
    }

    /// Collects the outcome of connection `index`'s exec, where it has one,
    /// and answers its request.
    fn collect(&mut self, index: usize) {
        let connection = &mut self.connections[index];
        let Some(flight) = &mut connection.flight else {
            return;
        };
        let line = match flight.running.try_wait() {
            Ok(None) => return,
            Ok(Some(status)) => {
                let status = flight.escalation.outcome(status);
                let code = status.map_or(crate::exit::TIMED_OUT, |status| status.shell_code());
                let exited = events::Exited::of(status, flight.running.usage().as_ref(), code);
                result(
                    &flight.id,
                    serde_json::to_value(exited).unwrap_or(Value::Null),
                )
            }
            Err(error) => {
                let refusal = Refusal::of_fault(Fault::of_cage(&error))
                    .with("shell-code", json!(error.shell_code()));
                refusal.response(&flight.id)
            }
        };
        let flight = connection.flight.take().expect("checked above");
        match flight.reports {
            Some(handoff) => {
                // The thread writes it after the exec's last report; where the
                // thread has gone, it is written here.
                if let Err(mpsc::SendError(line)) = handoff.send(line) {
                    self.answer(index, line);
                }
            }
            None => self.answer(index, line),
        }
    }

    /// Acts on every deadline that has passed: an exec's timeout and the kill
    /// after it, the session's own kill, a client's last words, and the
    /// listener's return to the poll.
    fn expire(&mut self) {
        let now = Instant::now();
        let passed = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        for index in 0..self.connections.len() {
            let connection = &mut self.connections[index];
            if let Some(flight) = &mut connection.flight
                && passed(flight.escalation.deadline())
                && let Err(error) = flight.escalation.expire(&mut flight.running)
            {
                self.say_failed("ending an exec past its deadline", &error);
            }
            if let Some(client) = &self.connections[index].client
                && passed(client.last_words)
            {
                self.lose(index);
            }
        }
        if self.ended.is_none()
            && let Some((_, escalation)) = &mut self.ending
            && passed(escalation.deadline())
            && let Err(error) = escalation.expire(&mut self.sandbox)
        {
            self.say_failed("ending the sandbox past its deadline", &error);
        }
        if passed(self.listener_resumes) {
            self.listener_resumes = None;
        }
    }

    /// Lets go of every connection with nothing left to do: its client gone and
    /// no exec running. One whose client is no longer read, with no exec
    /// running and no `stop` waiting for its answer, ends once its client has
    /// taken what it is owed.
    fn sweep(&mut self) {
        self.connections
            .retain(|connection| match &connection.client {
                Some(client) => {
                    if !client.reading && client.stop.is_none() && connection.flight.is_none() {
                        client.outbox.end();
                    }
                    true
                }
                None => connection.flight.is_some(),
            });
    }
}

/// Whether the client of `stream` has closed its socket both ways, which
/// `poll` reports as a hangup; a client that only shut its sending side has
/// not.
fn peer_has_gone(stream: &UnixStream) -> bool {
    let mut fds = [PollFd::new(stream, PollFlags::empty())];
    match rustix::event::poll(&mut fds, Some(&Timespec::default())) {
        Ok(_) => fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR),
        Err(_) => false,
    }
}

/// Tells a connection that is not served why, as well as a socket that is
/// about to close can.
fn turn_away(stream: &UnixStream, refusal: Refusal) {
    let line = refusal.response(&Value::Null);
    // Without waiting: a fresh connection's buffer takes one line, and a peer
    // that does not read it loses nothing it was owed.
    let _ = rustix::net::send(stream, &line, SendFlags::DONTWAIT | SendFlags::NOSIGNAL);
}

/// Helpers the unit tests of the session's modules share, and its client's.
#[cfg(test)]
pub(crate) mod fixture {
    use std::os::fd::OwnedFd;

    /// A descriptor to pass: one end of a pipe.
    pub(crate) fn descriptor() -> OwnedFd {
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .expect("a pipe")
            .0
    }
}
