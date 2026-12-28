//! The clients of a socket `fcage` serves: taking their connections, each only
//! from a process of `fcage`'s own user namespace and only so many at once, and
//! reading and writing one connection within bounds.
//!
//! Two servers take their clients through it. A session's runs commands for
//! them, and the one `--netstack-ask` starts puts the network stack's requests
//! to them ([`netstack::Asking`](crate::netstack::Asking)). Each polls its
//! [`Door`] and its [`Client`]s beside whatever else it waits on, from one
//! thread, and decides itself what a message asks for.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferroday_cage::{ErrorChain, Pty};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::net::SendFlags;
use serde_json::Value;

use super::outbox::{Outbox, OutboxHandle};
use super::protocol::Refusal;
use super::wire::{Framed, Reader};
use crate::output::Reporter;

/// How long a server's end waits, for every connection at once, for the
/// writers to deliver what they hold before giving up on a client that does
/// not read, and how long a client that broke the protocol has to take the
/// error saying so.
pub(crate) const LAST_WORDS: Duration = Duration::from_secs(2);

/// The most connections taken, and the most messages of one connection's
/// served, on one wakeup, so the others, and the deadlines, are served between
/// them.
pub(crate) const BATCH: usize = 32;

/// How long the listener sits out of the poll after an accept failed for a
/// reason of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the server until the host recovers.
/// A forward's figure for its own listener.
pub(super) const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// A server's listener, and what decides which connections it takes.
pub(crate) struct Door {
    /// The listener, until the server closes it, which refuses every
    /// connection after.
    listener: Option<UnixListener>,
    /// When a listener sitting out an accept failure is polled again; `None`
    /// while it is polled.
    resumes: Option<Instant>,
    /// Whether a connection could not be taken, or was one too many, since the
    /// last one was taken. Only the first of a run of them is reported.
    refusing: bool,
    /// What serves, as a refusal and a report name it: "the session".
    server: &'static str,
    /// The most connections it serves at once.
    most: usize,
}

impl Door {
    /// The door of `server`, which takes the connections of `listener` and
    /// serves at most `most` at once.
    pub(crate) fn new(listener: UnixListener, server: &'static str, most: usize) -> Door {
        Door {
            listener: Some(listener),
            resumes: None,
            refusing: false,
            server,
            most,
        }
    }

    /// The listener to poll, or `None` while it sits out a failure and once it
    /// is closed.
    pub(crate) fn listener(&self) -> Option<&UnixListener> {
        self.listener.as_ref().filter(|_| self.resumes.is_none())
    }

    /// When a listener sitting out a failure is polled again.
    pub(crate) fn resumes(&self) -> Option<Instant> {
        self.resumes
    }

    /// Returns a listener that has sat out its failure as of `now` to the
    /// poll.
    pub(crate) fn expire(&mut self, now: Instant) {
        if self.resumes.is_some_and(|at| at <= now) {
            self.resumes = None;
        }
    }

    /// Closes the listener: no further connection is taken.
    pub(crate) fn close(&mut self) {
        self.listener = None;
    }

    /// Takes the connections waiting, up to [`BATCH`] of them, for a server
    /// that serves `serving` already. Each is taken only where its peer runs in
    /// `fcage`'s own user namespace, and where there is a place for it; one
    /// turned away is told why, and `reporter` says so.
    pub(crate) fn accept(&mut self, serving: usize, reporter: &Reporter) -> Vec<Client> {
        let mut taken = Vec::new();
        for _ in 0..BATCH {
            let Some(listener) = &self.listener else {
                break;
            };
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // A connection that went before it was taken, or a limit on
                // descriptors, which the listener's return to the poll asks
                // again about.
                Err(error) => {
                    self.resumes = Instant::now().checked_add(ACCEPT_BACKOFF);
                    if !std::mem::replace(&mut self.refusing, true) {
                        reporter.report_failure("taking a connection", &error);
                    }
                    break;
                }
            };
            if let Err((refusal, why)) = self.place(&stream) {
                turn_away(&stream, refusal);
                reporter.report(format_args!(
                    "fcage: refused a connection to {}: {why}",
                    self.server
                ));
                continue;
            }
            if serving + taken.len() >= self.most {
                turn_away(
                    &stream,
                    Refusal::new(
                        "too-many-connections",
                        format!(
                            "{} serves {} connections at once, and has that many",
                            self.server, self.most
                        ),
                    ),
                );
                if !std::mem::replace(&mut self.refusing, true) {
                    reporter.report(format_args!(
                        "fcage: refused a connection to {} past the {} served at once; any \
                         further one is refused without a report until one is taken",
                        self.server, self.most
                    ));
                }
                continue;
            }
            match Client::start(stream) {
                Ok(client) => {
                    self.refusing = false;
                    taken.push(client);
                }
                Err(error) => {
                    reporter
                        .report_failure("starting the thread that writes to a connection", &error);
                }
            }
        }
        taken
    }

    /// Refuses a peer outside `fcage`'s own user namespace, and one that cannot
    /// be placed, with what the peer is told and what is reported.
    fn place(&self, stream: &UnixStream) -> Result<(), (Refusal, String)> {
        let (text, why) = match ferroday_cage::host::peer_in_own_user_namespace(stream) {
            Ok(true) => return Ok(()),
            Ok(false) => (
                format!(
                    "{} serves only processes of its own user namespace; a sandbox's process is \
                     refused",
                    self.server
                ),
                "it runs in another user namespace, as a sandbox's process does".to_string(),
            ),
            Err(error) => (
                format!(
                    "{} cannot tell where this process runs, and serves only processes it can \
                     place",
                    self.server
                ),
                format!(
                    "its user namespace cannot be read: {}",
                    ErrorChain::new(&error)
                ),
            ),
        };
        Err((Refusal::new("peer-refused", text), why))
    }
}

/// What a client's connection holds next for its server.
pub(crate) enum Heard {
    /// A whole message, without its newline, and the descriptors its first byte
    /// carried.
    Message(Vec<u8>, Vec<OwnedFd>),
    /// Nothing to serve until the poll reports more.
    Nothing,
    /// The client has closed its socket both ways, or it can no longer be read.
    Gone,
    /// The client broke the protocol. It is told so, nothing more is read from
    /// it, and its connection ends once it has taken what it is owed, or at the
    /// end of its [`LAST_WORDS`].
    Broken,
}

/// One client's connection: its socket, what it has sent of the message being
/// read, and what is written to it.
pub(crate) struct Client {
    stream: Arc<UnixStream>,
    reader: Reader,
    outbox: Outbox,
    /// Whether its messages are still read: not once the client has shut its
    /// side, or broken the protocol.
    reading: bool,
    /// When a client that broke the protocol is taken for gone, whatever of
    /// the error saying so it has not taken by then.
    last_words: Option<Instant>,
}

impl Client {
    /// A client connected on `stream`, with the thread that writes to it.
    pub(crate) fn start(stream: UnixStream) -> io::Result<Client> {
        let stream = Arc::new(stream);
        Ok(Client {
            outbox: Outbox::start(&stream)?,
            stream,
            reader: Reader::default(),
            reading: true,
            last_words: None,
        })
    }

    /// The connection's socket.
    pub(crate) fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// What to poll the connection for. A client no longer read is still
    /// watched for its close, which `poll` reports whatever is asked.
    pub(crate) fn interest(&self) -> PollFlags {
        match self.reading {
            true => PollFlags::IN,
            false => PollFlags::empty(),
        }
    }

    /// Whether its messages are still read.
    pub(crate) fn is_read(&self) -> bool {
        self.reading
    }

    /// When a client that broke the protocol is taken for gone; `None` for
    /// one that has not.
    pub(crate) fn last_words(&self) -> Option<Instant> {
        self.last_words
    }

    /// Reads the client's next message, without waiting.
    pub(crate) fn next(&mut self) -> Heard {
        // Watched for its close alone, which `poll` reports as a hangup: the
        // client's, or the writer's, once everything is written or the client
        // takes nothing more.
        if !self.reading || self.outbox.closed() {
            return self.gone_or_nothing();
        }
        match self.reader.next(&self.stream) {
            Ok(Framed::Message(message, fds)) => Heard::Message(message, fds),
            Ok(Framed::Pending) => self.gone_or_nothing(),
            // The client shut its side: no further message comes, and what it
            // asked for is still answered.
            Ok(Framed::Closed) => {
                self.reading = false;
                self.gone_or_nothing()
            }
            Ok(Framed::Refused(why)) => {
                let refusal = Refusal::new("protocol", why.to_string());
                self.outbox.deliver(refusal.response(&Value::Null));
                self.reading = false;
                self.last_words = Instant::now().checked_add(LAST_WORDS);
                self.outbox.end();
                Heard::Broken
            }
            Err(_) => Heard::Gone,
        }
    }

    /// [`Heard::Gone`] where the client has closed its socket both ways, which
    /// `poll` reports as a hangup. A client that only shut its sending side has
    /// not.
    fn gone_or_nothing(&self) -> Heard {
        let mut fds = [PollFd::new(&*self.stream, PollFlags::empty())];
        let gone = rustix::event::poll(&mut fds, Some(&Timespec::default())).is_ok()
            && fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR);
        match gone {
            true => Heard::Gone,
            false => Heard::Nothing,
        }
    }

    /// Hands the client a line it is owed. A client that broke the protocol is
    /// owed nothing more.
    pub(crate) fn answer(&self, line: Vec<u8>) {
        if self.last_words.is_none() {
            self.outbox.deliver(line);
        }
    }

    /// [`answer`](Self::answer), with `terminal` on the line's first byte. A
    /// terminal that does not reach the client closes with the line that
    /// carried it.
    pub(super) fn answer_with(&self, line: Vec<u8>, terminal: Pty) {
        if self.last_words.is_none() {
            self.outbox.deliver_with(line, terminal);
        }
    }

    /// A handle for another thread to hand the client lines.
    pub(super) fn handle(&self) -> OutboxHandle {
        self.outbox.handle()
    }

    /// Ends the connection once the client has taken what it is owed, without
    /// waiting for that.
    pub(crate) fn end(&self) {
        self.outbox.end();
    }

    /// Lets a client whose connection is [ending](Self::end) take what it is
    /// owed, by `deadline` at the latest, and ends the connection.
    pub(crate) fn finish(self, deadline: Option<Instant>) {
        self.outbox.finish(deadline);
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
