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
//! at a time, and its close ends the exec it is running.
//!
//! Descriptors travel with a message's first byte, as sd-varlink's rule has
//! them: an `exec` that passes its streams sends them attached to the first
//! byte of its request. The server reads each message's first byte alone and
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
//! thread of its own that writes to it, so a client that stops reading holds
//! up only what is written to it. An exec whose seccomp filter reports its
//! refusals has a thread handing them on.

mod outbox;
mod protocol;
mod socket;
mod wire;

pub(crate) use protocol::{Disposition, ExecParams, line};
pub(crate) use socket::{Socket, address_in, open_directory, open_until_closed, place};
pub(crate) use wire::{Framed, Reader, send_message};

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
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
use protocol::{Refusal, Request, SignalParams, exec_event, result};

/// How long a session's end waits, for every connection at once, for the
/// writers to deliver what they hold before giving up on a client that does
/// not read.
const LAST_WORDS: Duration = Duration::from_secs(2);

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
    /// The socket.
    stream: UnixStream,
    /// What it has sent of the message being read.
    reader: Reader,
    /// What is written to it.
    outbox: Outbox,
    /// The exec it is running, if any.
    flight: Option<Flight>,
    /// Whether its requests are still read: not once the client has shut its
    /// side, or broken the protocol.
    reading: bool,
    /// Whether the client has gone, its socket closed both ways, or must be
    /// taken for gone: its exec is ended, and nothing more is written to it.
    gone: bool,
    /// The `stop` requests it made, answered once the sandbox has ended.
    stops: Vec<Value>,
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
        // A handle's readiness descriptor reports its work once a wait has
        // asked it what it holds, so the sandbox's is asked once before the
        // poll waits on it, as each exec's is once it starts.
        self.collect_sandbox();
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
        for connection in &mut self.connections {
            for id in std::mem::take(&mut connection.stops) {
                connection.outbox.deliver(result(&id, json!({})));
            }
        }
        let deadline = Instant::now().checked_add(LAST_WORDS);
        for connection in std::mem::take(&mut self.connections) {
            connection.outbox.finish(deadline);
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
        if let Some(listener) = &self.listener {
            slots.push(Slot::Listener);
            fds.push(PollFd::new(listener, PollFlags::IN));
        }
        if let Some(input) = &self.until_closed {
            slots.push(Slot::UntilClosed);
            fds.push(PollFd::new(input, PollFlags::IN));
        }
        for (index, connection) in self.connections.iter().enumerate() {
            // A connection no longer read is still watched for its close,
            // which `poll` reports whatever was asked; one already gone is
            // watched for nothing.
            if !connection.gone {
                let interest = match connection.reading {
                    true => PollFlags::IN,
                    false => PollFlags::empty(),
                };
                slots.push(Slot::Connection(index));
                fds.push(PollFd::new(&connection.stream, interest));
            }
            if let Some(flight) = &connection.flight {
                slots.push(Slot::Flight(index));
                fds.push(PollFd::new(&flight.running, PollFlags::IN));
            }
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
                let mut fault = Fault::of("fcage", &io::Error::from(errno));
                fault.message = format!("waiting on the session: {}", fault.message);
                return Err(fault);
            }
        }
        Ok(slots
            .into_iter()
            .zip(&fds)
            .filter(|(_, fd)| !fd.revents().is_empty())
            .map(|(slot, _)| slot)
            .collect())
    }

    /// The soonest deadline an escalation waits for.
    fn next_deadline(&self) -> Option<Instant> {
        let session = self
            .ending
            .as_ref()
            .and_then(|(_, escalation)| escalation.deadline())
            .filter(|_| self.ended.is_none());
        self.connections
            .iter()
            .filter_map(|connection| connection.flight.as_ref())
            .filter_map(|flight| flight.escalation.deadline())
            .chain(session)
            .min()
    }

    /// Serves what `slot` says is ready.
    fn serve(&mut self, slot: Slot) {
        match slot {
            Slot::Signals => self.take_signals(),
            Slot::Sandbox => self.collect_sandbox(),
            Slot::Listener => self.accept(),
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
    fn read_until_closed(&mut self) {
        let Some(input) = self.until_closed.as_mut() else {
            return;
        };
        let mut discard = [0u8; 4096];
        loop {
            match input.read(&mut discard) {
                Ok(0) => {
                    self.until_closed = None;
                    self.begin_ending(EndReason::Closed);
                    return;
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) => {
                    self.say_failed(
                        "reading --serve-until-closed's input, which then ends the session",
                        &error,
                    );
                    self.until_closed = None;
                    self.begin_ending(EndReason::Closed);
                    return;
                }
            }
        }
    }

    /// Reports a failure the session goes on past.
    fn say_failed(&self, doing: &str, error: &(dyn std::error::Error + 'static)) {
        self.reporter.report(format_args!(
            "fcage: {doing}: {}",
            ferroday_cage::ErrorChain::new(error)
        ));
    }

    /// Takes the connections waiting, each only where its peer runs in the
    /// server's own user namespace.
    fn accept(&mut self) {
        let Some(listener) = &self.listener else {
            return;
        };
        loop {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // A connection that went before it was taken, or a limit on
                // descriptors, which the next wake asks again about.
                Err(error) => {
                    self.say_failed("taking a connection", &error);
                    return;
                }
            };
            match ferroday_cage::host::peer_in_own_user_namespace(&stream) {
                Ok(true) => {}
                answer => {
                    refuse_peer(&stream, &answer);
                    let why = match &answer {
                        Ok(_) => "it runs in another user namespace, as a sandbox's process does"
                            .to_string(),
                        Err(error) => format!(
                            "its user namespace cannot be read: {}",
                            ferroday_cage::ErrorChain::new(error)
                        ),
                    };
                    self.reporter
                        .report(format_args!("fcage: refused a connection: {why}"));
                    continue;
                }
            }
            match Outbox::start(&stream) {
                Ok(outbox) => self.connections.push(Connection {
                    stream,
                    reader: Reader::default(),
                    outbox,
                    flight: None,
                    reading: true,
                    gone: false,
                    stops: Vec::new(),
                }),
                Err(error) => {
                    self.say_failed("starting the thread that writes to a connection", &error);
                }
            }
        }
    }

    /// Reads the requests connection `index` has sent, and serves each.
    fn read(&mut self, index: usize) {
        loop {
            let connection = &mut self.connections[index];
            if !connection.reading {
                // Watched for its close alone: `poll` reports a hangup.
                if peer_has_gone(&connection.stream) {
                    self.lose(index);
                }
                return;
            }
            match connection.reader.next(&connection.stream) {
                Ok(Framed::Message(message, fds)) => self.request(index, &message, fds),
                Ok(Framed::Pending) => {
                    if peer_has_gone(&connection.stream) {
                        self.lose(index);
                    }
                    return;
                }
                // The client shut its side: no further request comes, and
                // what it asked for is still answered.
                Ok(Framed::Closed) => {
                    connection.reading = false;
                    if peer_has_gone(&connection.stream) {
                        self.lose(index);
                    }
                    return;
                }
                Ok(Framed::Refused(why)) => {
                    let refusal = Refusal::new("protocol", why.to_string());
                    connection.outbox.deliver(refusal.response(&Value::Null));
                    self.lose(index);
                    return;
                }
                Err(_) => {
                    self.lose(index);
                    return;
                }
            }
        }
    }

    /// Takes connection `index` for gone: nothing more is read from it or
    /// written to it, and its exec is ended, `SIGTERM` and then a kill past
    /// the grace, with no one left to answer.
    fn lose(&mut self, index: usize) {
        let connection = &mut self.connections[index];
        connection.reading = false;
        connection.gone = true;
        connection.stops.clear();
        if let Some(flight) = &mut connection.flight {
            flight.reports = None;
            flight.escalation = Escalation::new(Some(Duration::ZERO), flight.kill_after);
            if let Err(error) = flight.escalation.expire(&mut flight.running) {
                self.say_failed("ending the exec of a connection that ended", &error);
            }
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
            "stop" => match request.no_params() {
                Ok(()) => {
                    self.connections[index].stops.push(request.id.clone());
                    self.begin_ending(EndReason::Stop);
                    return;
                }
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

    /// Writes a response to connection `index`, closing the connection where
    /// it has stopped reading what it is sent.
    fn answer(&mut self, index: usize, line: Vec<u8>) {
        if !self.connections[index].outbox.deliver(line) {
            self.lose(index);
        }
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
        let (exec, timeout, kill_after) =
            params.into_exec(fds, self.path_lookup, self.kill_after)?;
        let mut running = self.sandbox.exec(&exec).map_err(|error| {
            let fault = Fault::of_cage(&error);
            Refusal::of_fault(fault).with("shell-code", json!(error.shell_code()))
        })?;
        let connection = &mut self.connections[index];
        connection
            .outbox
            .deliver(exec_event(&Event::started(running.pid()), &request.id));
        let reports = running.take_seccomp_reports().and_then(|reports| {
            ExecReports::start(reports, connection.outbox.handle(), request.id.clone())
                .inspect_err(|error| {
                    self.reporter.report(format_args!(
                        "fcage: starting the thread that hands on an exec's seccomp reports: {}",
                        ferroday_cage::ErrorChain::new(error)
                    ));
                })
                .ok()
        });
        connection.flight = Some(Flight {
            id: request.id.clone(),
            running,
            escalation: Escalation::new(timeout, kill_after),
            kill_after,
            reports,
        });
        self.collect(index);
        Ok(())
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
        if connection.gone {
            return;
        }
        match flight.reports {
            Some(handoff) => {
                // The thread writes it after the exec's last report; where the
                // thread has gone, it is written here.
                if let Err(mpsc::SendError(line)) = handoff.send(line) {
                    connection.outbox.deliver(line);
                }
            }
            None => {
                connection.outbox.deliver(line);
            }
        }
    }

    /// Acts on every escalation whose deadline has passed: an exec's timeout
    /// and the kill after it, and the session's own kill.
    fn expire(&mut self) {
        let now = Instant::now();
        for index in 0..self.connections.len() {
            if let Some(flight) = &mut self.connections[index].flight
                && flight.escalation.deadline().is_some_and(|at| at <= now)
                && let Err(error) = flight.escalation.expire(&mut flight.running)
            {
                self.say_failed("ending an exec past its deadline", &error);
            }
        }
        if self.ended.is_none()
            && let Some((_, escalation)) = &mut self.ending
            && escalation.deadline().is_some_and(|at| at <= now)
            && let Err(error) = escalation.expire(&mut self.sandbox)
        {
            self.say_failed("ending the sandbox past its deadline", &error);
        }
    }

    /// Lets go of every connection with nothing left to do: gone, or no longer
    /// read, with no exec running and no `stop` waiting for its answer.
    fn sweep(&mut self) {
        self.connections.retain(|connection| {
            let done = connection.flight.is_none()
                && (connection.gone || (!connection.reading && connection.stops.is_empty()));
            !done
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

/// Tells a refused peer why, as well as a socket that is about to close can,
/// and closes it.
fn refuse_peer(stream: &UnixStream, answer: &io::Result<bool>) {
    let text = match answer {
        Ok(_) => {
            "the session serves only processes of its own user namespace; a sandbox's \
                  process is refused"
        }
        Err(_) => {
            "the session cannot tell where this process runs, and serves only processes \
                   it can place"
        }
    };
    let line = Refusal::new("peer-refused", text.to_string()).response(&Value::Null);
    // Without waiting: a fresh connection's buffer takes one line, and a peer
    // that does not read it loses nothing it was owed.
    let _ = rustix::net::send(stream, &line, SendFlags::DONTWAIT | SendFlags::NOSIGNAL);
}

/// Helpers the unit tests of the session's modules share.
#[cfg(test)]
mod fixture {
    use std::os::fd::OwnedFd;

    /// A descriptor to pass: one end of a pipe.
    pub(super) fn descriptor() -> OwnedFd {
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .expect("a pipe")
            .0
    }
}
