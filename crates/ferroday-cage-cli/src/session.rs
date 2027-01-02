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
//! delivers a signal to the connection's exec; `pause` and `resume`, which stop
//! every process of the sandbox and let them run on; and `stop`, which ends the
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
//! Two calls hold the thread up. A pause returns once every process of the
//! sandbox has stopped, and the library undoes one that has not finished within
//! five seconds. Starting an exec returns once the command is executing. A
//! process of the sandbox can stop the command before its exec, where the signal
//! scope does not keep it from signaling, and the library then fails the start
//! after ten seconds. That is the longest a deadline, a signal that ends the
//! session, or another client waits.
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
//! client broke the protocol is first given
//! [`LAST_WORDS`](connection::LAST_WORDS) to take the error
//! saying so. One whose client has shut its sending side ends once the client
//! has taken everything it is owed.

mod clients;
mod connect;
mod connection;
mod outbox;
mod protocol;
mod socket;
mod wire;

pub(crate) use clients::{Clients, Kept};
pub(crate) use connect::{Caller, Peer, connect};
pub(crate) use connection::{BATCH, Heard};
pub(crate) use protocol::{
    Disposition, ExecParams, Message, Refusal, Request, Response, Sent, TerminalParams, request,
    result,
};
pub(crate) use socket::{Place, Socket, open_directory, open_until_closed, place, socket_in};
pub(crate) use wire::Framed;
#[cfg(test)]
pub(crate) use wire::send_message;

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use ferroday_cage::relay::{Escalation, Signals};
use ferroday_cage::{ConfigError, Error, ExitStatus, Running};
use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::process::Signal;
use serde_json::{Value, json};

use crate::events::{self, EndReason, Event, Fault};
use crate::output::Reporter;
use crate::poll::PollSet;
use outbox::{ExecReports, Handoff};
use protocol::{Asked, SignalParams, exec_event};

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
/// holds counts against the same limit and is bounded apart: a forward holds
/// two for each of the 128 connections it carries, its listener, both ends of
/// the pipe that stops it and a unix target's directory, 260 at its own bound,
/// and the network stack one for each flow it carries. A session that also
/// forwards or carries flows can meet the limit before it serves this many. A
/// connection it cannot then take stays queued and is asked for again after
/// [`ACCEPT_BACKOFF`](crate::poll::ACCEPT_BACKOFF), the first such failure
/// reported, and an exec it cannot start fails. `fcage` leaves the limit as it
/// found it, since every process of the sandbox inherits it, and a command that
/// sweeps or sizes its descriptors by the limit would pay for a raise it never
/// asked for; the guide's chapter on driving `fcage` from a program says to
/// raise it for a busy session.
const MAX_CONNECTIONS: usize = 69;

/// Written out as 69 in `--serve`'s help, in the crate's README and in the
/// guide's chapter on driving `fcage` from a program.
const _: () = assert!(MAX_CONNECTIONS == 69);

/// Whether `signal` is one of the four that ask a program to end: they end a
/// session, and `fcage --exec` forwards them to its command. Each is blocked and
/// read as data, as the relay reads them, and the others of the relay's set are
/// dropped.
///
/// The relay passes the same four on to its command. It is the library's, and
/// `fcage` is a crate apart.
pub(crate) fn asks_to_end(signal: i32) -> bool {
    [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT]
        .iter()
        .any(|ending| ending.as_raw() == signal)
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// What a session holds while it serves.
pub struct Session<'a> {
    /// The sandbox's handle.
    sandbox: Running<'static>,
    /// Its connections, and where they come in until the session begins to end,
    /// when closing that refuses every connection after.
    clients: Clients<Connection>,
    /// The signals that end the session, read as data.
    signals: &'a Signals,
    /// `--serve-until-closed`'s input, until it ends.
    until_closed: Option<File>,
    /// Where the server's own reports go: the run's event stream or standard
    /// error, through a thread that never holds up the session.
    reporter: Reporter,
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
    /// Whether a `pause` holds the sandbox stopped. It is the session's, and
    /// outlives the connection that asked for it.
    paused: bool,
}

/// What the session keeps of one client's connection. Where the client goes, its
/// exec is ended, with no one left to answer, and the connection holds its place
/// until it has.
#[derive(Default)]
struct Connection {
    /// The `stop` request its client made, answered once the sandbox has ended.
    stop: Option<Value>,
    /// The exec it is running, if any.
    flight: Option<Flight>,
}

impl Kept for Connection {
    fn awaits(&self) -> bool {
        self.stop.is_some() || self.flight.is_some()
    }

    fn outlives_client(&self) -> bool {
        self.flight.is_some()
    }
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
    reports: Option<Handoff>,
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
            clients: Clients::new(listener, "the session", MAX_CONNECTIONS),
            signals,
            until_closed,
            reporter,
            kill_after,
            path_lookup,
            ending: None,
            ended: None,
            paused: false,
        }
    }

    /// Serves until the session ends, and answers why it did. Each exec still
    /// running when the sandbox ends is answered, and each client given its last
    /// words to take what it is owed; see [`Clients::finish`].
    pub fn run(mut self) -> Result<EndReason, Fault> {
        while !self.finished() {
            for (slot, _) in self.wait()? {
                self.serve(slot);
            }
            self.expire();
            self.clients.sweep();
        }
        // The sandbox's end begins the session's where nothing else had, so a
        // finished session is always ending.
        let reason = self
            .ending
            .as_ref()
            .map_or(EndReason::Stop, |(reason, _)| *reason);
        for (index, connection) in self.clients.all_kept() {
            if let Some(id) = &connection.stop {
                self.clients.answer(index, result(id, json!({})));
            }
        }
        self.clients.finish();
        Ok(reason)
    }

    /// Whether the session is done: the sandbox has ended and every exec has
    /// been collected.
    fn finished(&self) -> bool {
        self.ended.is_some() && self.flights().next().is_none()
    }

    /// The execs running, each with its connection's index.
    fn flights(&self) -> impl Iterator<Item = (usize, &Flight)> {
        self.clients
            .all_kept()
            .filter_map(|(index, connection)| Some((index, connection.flight.as_ref()?)))
    }

    /// Waits until something the session holds is ready, or its next
    /// deadline, and answers what is ready.
    fn wait(&self) -> Result<Vec<(Slot, PollFlags)>, Fault> {
        let mut set = PollSet::until(self.next_deadline());
        set.watch(Slot::Signals, self.signals, PollFlags::IN);
        if self.ended.is_none() {
            set.watch(Slot::Sandbox, &self.sandbox, PollFlags::IN);
        }
        if let Some(input) = &self.until_closed {
            set.watch(Slot::UntilClosed, input, PollFlags::IN);
        }
        self.clients.watch(&mut set, Slot::Connection);
        for (index, flight) in self.flights() {
            set.watch(Slot::Flight(index), &flight.running, PollFlags::IN);
        }
        self.clients.watch_door(&mut set, Slot::Listener);
        set.wait().map_err(|errno| {
            Fault::doing("fcage", "waiting on the session", &io::Error::from(errno))
        })
    }

    /// The soonest deadline: an escalation's, a client's last words', or the
    /// listener's return to the poll.
    fn next_deadline(&self) -> Option<Instant> {
        let session = self
            .ending
            .as_ref()
            .and_then(|(_, escalation)| escalation.deadline())
            .filter(|_| self.ended.is_none());
        self.flights()
            .filter_map(|(_, flight)| flight.escalation.deadline())
            .chain(session)
            .chain(self.clients.deadline())
            .min()
    }

    /// Serves what `slot` says is ready.
    fn serve(&mut self, slot: Slot) {
        match slot {
            Slot::Signals => self.take_signals(),
            Slot::Sandbox => self.collect_sandbox(),
            Slot::Listener => self
                .clients
                .accept(&self.reporter, |_| Connection::default()),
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
            if !asks_to_end(signal) {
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
    /// past the grace. One that is paused is resumed, so it can act on the
    /// request.
    fn begin_ending(&mut self, reason: EndReason) {
        if self.ending.is_some() {
            return;
        }
        self.clients.close();
        let mut escalation = Escalation::new(Some(Duration::ZERO), self.kill_after);
        if self.ended.is_none()
            && let Err(error) = escalation.expire(&mut self.sandbox)
        {
            self.say_failed("asking the sandbox to end", &error);
        }
        if std::mem::take(&mut self.paused)
            && let Err(error) = self.sandbox.resume()
        {
            self.say_failed("resuming the paused sandbox as it ends", &error);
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
        self.reporter.report_failure(doing, error);
    }

    /// Reads the requests connection `index` has sent, up to [`BATCH`] of
    /// them, and serves each. The poll reports what is left.
    fn read(&mut self, index: usize) {
        for _ in 0..BATCH {
            match self.clients.next(index) {
                Heard::Message(message, fds) => self.request(index, &message, fds),
                Heard::Blank => {}
                Heard::Nothing => return,
                // Its exec is ended with it. A connection whose client broke
                // the protocol ends once it has taken the error saying so.
                Heard::Gone | Heard::Broken => {
                    self.clients.kept(index).stop = None;
                    self.end_exec(index);
                    return;
                }
            }
        }
    }

    /// Ends the exec connection `index` is running, `SIGTERM` and then a kill
    /// past the grace, with no one left to answer.
    fn end_exec(&mut self, index: usize) {
        let Some(flight) = &mut self.clients.kept(index).flight else {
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
        let request = match Request::parse(message) {
            Ok(request) => request,
            Err((id, refusal)) => {
                self.clients.answer(index, refusal.response(&id));
                return;
            }
        };
        let answer = match request.method.as_str() {
            "hello" => request.hello(),
            "exec" => match self.exec(index, &request, fds) {
                // Answered once it ends.
                Ok(()) => return,
                Err(refusal) => Err(refusal),
            },
            "signal" => self.signal(index, &request),
            "pause" => self.pause(&request),
            "resume" => self.resume(&request),
            "stop" => match self.stop(index, &request) {
                // Answered once the sandbox has ended.
                Ok(()) => return,
                Err(refusal) => Err(refusal),
            },
            _ => Err(request.unknown_method("hello, exec, signal, pause, resume and stop")),
        };
        let line = answer.unwrap_or_else(|refusal| refusal.response(&request.id));
        self.clients.answer(index, line);
    }

    /// Begins the session's end for connection `index`, whose one `stop` the
    /// request is.
    fn stop(&mut self, index: usize, request: &Request) -> Result<(), Refusal> {
        request.no_params()?;
        let stop = &mut self.clients.kept(index).stop;
        if stop.is_some() {
            return Err(Refusal::new(
                "busy",
                "the connection has a stop waiting already, which is answered once the sandbox \
                 has ended"
                    .to_string(),
            ));
        }
        *stop = Some(request.id.clone());
        self.begin_ending(EndReason::Stop);
        Ok(())
    }

    /// Refuses what an ending session no longer does.
    fn serving(&self) -> Result<(), Refusal> {
        match (&self.ending, self.ended) {
            (None, _) => Ok(()),
            (Some(_), None) => Err(Refusal::new("ending", "the session is ending".to_string())),
            (Some(_), Some(_)) => Err(Refusal::new(
                "sandbox-ended",
                "the sandbox has ended".to_string(),
            )),
        }
    }

    /// Stops every process of the sandbox, and answers once they have.
    fn pause(&mut self, request: &Request) -> Result<Vec<u8>, Refusal> {
        request.no_params()?;
        self.serving()?;
        self.sandbox.pause().map_err(|error| unpaused(&error))?;
        self.paused = true;
        Ok(result(&request.id, json!({})))
    }

    /// Lets every process of a paused sandbox run on.
    fn resume(&mut self, request: &Request) -> Result<Vec<u8>, Refusal> {
        request.no_params()?;
        self.sandbox.resume().map_err(|error| unpaused(&error))?;
        self.paused = false;
        Ok(result(&request.id, json!({})))
    }

    /// Starts the exec `request` asks for on connection `index`, with `fds`
    /// as the streams it passes.
    fn exec(&mut self, index: usize, request: &Request, fds: Vec<OwnedFd>) -> Result<(), Refusal> {
        if self.clients.kept(index).flight.is_some() {
            return Err(Refusal::new(
                "busy",
                "the connection runs an exec already; a connection runs one at a time".to_string(),
            ));
        }
        self.serving()?;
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
            None => self.clients.answer(index, started),
            // The primary goes to the client with the event, and the session
            // keeps no copy of it. Where no client is left to take it, it
            // closes here, which hangs the terminal up.
            Some(pty) => {
                if let Some(client) = self.clients.client(index) {
                    client.answer_with(started, pty);
                }
            }
        }
        let reports = self.hand_on_reports(index, &mut running, &request.id);
        self.clients.kept(index).flight = Some(Flight {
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
    ) -> Option<Handoff> {
        let client = self.clients.client(index)?;
        let reports = running.take_seccomp_reports()?;
        match ExecReports::start(reports, client.handle(), id.clone()) {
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
        let flight = self
            .clients
            .kept(index)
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
            Err(Error::Signal { source, .. })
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
        let connection = self.clients.kept(index);
        let Some(flight) = &mut connection.flight else {
            return;
        };
        let line = match flight.running.try_wait() {
            Ok(None) => return,
            Ok(Some(status)) => {
                let status = flight.escalation.outcome(status);
                let code = status.map_or(crate::exit::TIMED_OUT, |status| status.shell_code());
                let exited = events::Exited::of(status, flight.running.usage().as_ref(), code);
                result(&flight.id, exited)
            }
            Err(error) => {
                let fault = Fault::of_cage(&error).using(flight.running.usage().as_ref());
                let refusal =
                    Refusal::of_fault(fault).with("shell-code", json!(error.shell_code()));
                refusal.response(&flight.id)
            }
        };
        let flight = connection.flight.take().expect("checked above");
        match flight.reports {
            Some(handoff) => {
                // The thread writes it after the exec's last report; where the
                // thread has gone, it is written here.
                if let Err(line) = handoff.send(line) {
                    self.clients.answer(index, line);
                }
            }
            None => self.clients.answer(index, line),
        }
    }

    /// Acts on every deadline that has passed: an exec's timeout and the kill
    /// after it, the session's own kill, a client's last words, and the
    /// listener's return to the poll.
    fn expire(&mut self) {
        let now = Instant::now();
        let passed = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        for index in 0..self.clients.len() {
            if let Some(flight) = &mut self.clients.kept(index).flight
                && passed(flight.escalation.deadline())
                && let Err(error) = flight.escalation.expire(&mut flight.running)
            {
                self.say_failed("ending an exec past its deadline", &error);
            }
        }
        if self.ended.is_none()
            && let Some((_, escalation)) = &mut self.ending
            && passed(escalation.deadline())
            && let Err(error) = escalation.expire(&mut self.sandbox)
        {
            self.say_failed("ending the sandbox past its deadline", &error);
        }
        self.clients.expire(now);
    }
}

/// The refusal of a `pause` or a `resume` that `error` failed. A session with no
/// cgroup has a code of its own, since no later request will fare better.
fn unpaused(error: &Error) -> Refusal {
    match error {
        Error::Config(ConfigError::PauseWithoutCgroup) => Refusal::new(
            "no-cgroup",
            "the session's sandbox has no cgroup of its own to pause it through; \
             --cgroup-parent gives it one"
                .to_string(),
        ),
        _ => Refusal::of_fault(Fault::of_cage(error)),
    }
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
