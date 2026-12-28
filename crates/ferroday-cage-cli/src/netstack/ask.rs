//! `--netstack-ask`: the network stack's requests, put to the clients of a
//! socket, and their answers.
//!
//! The stack asks before it refuses a destination no rule matches, and holds
//! what the sandbox attempted until it is answered. The socket carries each
//! request to every client that watches, and takes the first answer. A person
//! answers through one such client, `fcage --approve`
//! ([`approve`](mod@super::approve)).
//!
//! # The protocol
//!
//! It is a session's ([`session`](crate::session)): one JSON object on each
//! line, taken from a process of `fcage`'s own user namespace alone, so no
//! process of the sandbox answers for itself. A client has two methods.
//!
//! - `hello` answers with the `protocol` and the `fcage` release.
//! - `watch` answers with an empty result, and from then on the client is sent
//!   each request, beginning with those that are open.
//!
//! The server's request to a client that watches is `allow-destination`, whose
//! params say what the sandbox asks for. The client answers it as the server
//! answers a client, with the request's `id`, and says yes or no to what was
//! asked:
//!
//! ```text
//! {"id":"ask-7","method":"allow-destination","params":{"name":"crates.io","rule":"crates.io","expires-in":118,"text":"..."}}
//! {"id":"ask-7","result":{"allow":true}}
//! ```
//!
//! An answer states no rule of its own, and one that tries is refused, as every
//! unknown member is: what a run may reach is for its launch to state, and an
//! answer admits no more than the request showed. An answer refused so leaves
//! the request open. The first answer settles it, and every client that watches
//! is sent the `answered` event that says how, the one that answered included.
//!
//! A request nobody answers in time is refused, and its `answered` says
//! `unanswered`. It can still be answered, which counts for the sandbox's next
//! attempt, until the stack asks the same again, or [`MAX_LATE`] others have
//! run out since.
//!
//! # Threads
//!
//! The requests come from a queue that only a blocking call reads, and the
//! clients from sockets that `poll` watches. So one thread waits on the queue
//! and hands each request to the other, which serves the clients and waits on
//! none of them.

use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::Instant;

use ferroday_cage::{NetStackRequest, NetStackRequests};
use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use serde::Deserialize;
use serde_json::json;

use crate::events::{self, Event, Outcome, Requested};
use crate::output::Reporter;
use crate::session::{
    BATCH, Client, Door, Heard, LAST_WORDS, Message, Refusal, Request, Response, Socket, line,
    result,
};

/// The most clients the socket serves at once.
const MAX_CLIENTS: usize = 16;

/// The most requests whose time ran out that can still be answered. As many as
/// the stack holds open at once, so all it asked together can be answered late
/// together.
pub(super) const MAX_LATE: usize = 32;

/// The result a client answers a request with, as a refusal of another says it.
const EXPECTED: &str = r#"{"allow": true} or {"allow": false}"#;

/// The network stack's requests being put to the socket's clients.
pub(crate) struct Asking {
    /// The socket, removed once the requests have ended.
    socket: Socket,
    /// The thread that waits for the stack's requests.
    forwarder: JoinHandle<()>,
    /// The thread that serves the clients, and answers with the rules they
    /// allowed.
    server: JoinHandle<Vec<String>>,
}

impl Asking {
    /// Starts putting `requests` to the clients of `socket`, and saying each and
    /// what became of it through `reporter`.
    pub(crate) fn start(
        requests: NetStackRequests,
        mut socket: Socket,
        reporter: Reporter,
    ) -> io::Result<Asking> {
        let listener = socket
            .take_listener()
            .ok_or_else(|| io::Error::other("the socket is served already"))?;
        let wake = Arc::new(Wake::new()?);
        let (queue, asked) = mpsc::sync_channel(BATCH);
        let waking = Arc::clone(&wake);
        // First, since this one ends with the stack whatever becomes of the
        // other.
        let forwarder = std::thread::Builder::new()
            .name("fcage-ask-requests".to_string())
            .spawn(move || {
                while let Ok(request) = requests.recv() {
                    // Nobody serves the clients any more, so what is asked from
                    // here on is refused at once.
                    if queue.send(request).is_err() {
                        break;
                    }
                    waking.send();
                }
                // Gone before the wake, which then finds the requests ended.
                drop(queue);
                waking.send();
            })?;
        let server = Server {
            door: Door::new(listener, "the ask socket", MAX_CLIENTS),
            clients: Vec::new(),
            asked,
            wake,
            open: Vec::new(),
            late: VecDeque::new(),
            made: 0,
            granted: Vec::new(),
            ended: false,
            reporter,
        };
        let server = std::thread::Builder::new()
            .name("fcage-ask".to_string())
            .spawn(move || server.run())?;
        Ok(Asking {
            socket,
            forwarder,
            server,
        })
    }

    /// Waits until every request is settled, which is once the stack has
    /// stopped, removes the socket, and hands back the rules the clients
    /// allowed, each once, in the order they were first allowed.
    pub(crate) fn finish(self) -> Vec<String> {
        // A thread that panicked has nothing left to hand on.
        let _ = self.forwarder.join();
        let granted = self.server.join().unwrap_or_default();
        drop(self.socket);
        granted
    }
}

/// What wakes the thread that serves the clients: an eventfd it polls.
///
/// A second answer to the library's `poll::Wake`, which is private to it, and
/// `fcage` is a crate apart. It carries nothing but the wake: what the thread is
/// woken for is queued before it is sent.
struct Wake(OwnedFd);

impl Wake {
    fn new() -> io::Result<Wake> {
        let flags = EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK;
        Ok(Wake(rustix::event::eventfd(0, flags)?))
    }

    /// Wakes the thread. A wake it has not taken yet stands for this one too,
    /// so nothing is lost where the count is full.
    fn send(&self) {
        while rustix::io::write(&self.0, &1u64.to_ne_bytes()) == Err(Errno::INTR) {}
    }

    /// Takes the wakes sent so far.
    fn clear(&self) {
        let mut count = [0; 8];
        while rustix::io::read(&self.0, &mut count) == Err(Errno::INTR) {}
    }
}

/// A request that can be answered.
struct Held {
    /// What the clients and the events call it.
    id: String,
    request: NetStackRequest,
    /// When its time is up; `None` where that is past what the clock counts to.
    deadline: Option<Instant>,
}

impl Held {
    /// The rule an answer allows or refuses, as a rule is written.
    fn rule(&self) -> String {
        self.request.suggested().to_string()
    }

    /// The request as a client that watches is sent it.
    fn line(&self) -> Vec<u8> {
        line(&json!({
            "id": self.id,
            "method": "allow-destination",
            "params": Requested::of(&self.id, &self.request),
        }))
    }
}

/// A client of the socket's.
struct Watcher {
    client: Client,
    /// The process that connected, where the connection names one.
    pid: Option<u32>,
    /// Whether it has asked for the requests.
    watching: bool,
    /// Whether it has gone, so nothing is served to it and it gives its place
    /// back.
    gone: bool,
}

/// A client's answer to a request, whose every other member is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, expecting = "an object")]
struct Verdict {
    allow: bool,
}

/// What a wait of the server's found ready.
enum Slot {
    /// The stack asks, or has ended.
    Woken,
    /// A client has sent something, or gone.
    Client(usize),
    /// A client waits to be taken.
    Listener,
}

/// The thread that puts the requests to the clients.
struct Server {
    door: Door,
    clients: Vec<Watcher>,
    /// The requests the stack made, from the thread that waits for them.
    asked: Receiver<NetStackRequest>,
    /// Sent once a request is queued, and once no more will be.
    wake: Arc<Wake>,
    /// The requests in their time, oldest first.
    open: Vec<Held>,
    /// Those whose time ran out, which can still be answered, oldest first.
    late: VecDeque<Held>,
    /// How many requests the stack has made, which names the next.
    made: u64,
    /// The rules allowed so far, each once.
    granted: Vec<String>,
    /// Whether the stack has stopped, so nothing more is asked.
    ended: bool,
    reporter: Reporter,
}

impl Server {
    /// Serves until the stack has stopped, and answers with the rules the
    /// clients allowed.
    fn run(mut self) -> Vec<String> {
        while !self.ended {
            let ready = match self.wait() {
                Ok(ready) => ready,
                // The requests go with this thread, which refuses them, and
                // the stack refuses what it would ask from here on.
                Err(error) => {
                    self.reporter
                        .report_failure("waiting on the clients of --netstack-ask", &error);
                    break;
                }
            };
            for slot in ready {
                match slot {
                    Slot::Woken => self.take_requests(),
                    Slot::Client(index) => self.read(index),
                    Slot::Listener => self.accept(),
                }
            }
            self.expire();
            self.sweep();
        }
        self.door.close();
        for held in std::mem::take(&mut self.open) {
            self.settled(&held.id, &held.rule(), Outcome::RunEnded);
        }
        let deadline = Instant::now().checked_add(LAST_WORDS);
        for watcher in &self.clients {
            watcher.client.end();
        }
        for watcher in self.clients {
            watcher.client.finish(deadline);
        }
        self.granted
    }

    /// Waits until something is ready, or the next deadline, and answers what
    /// is ready.
    fn wait(&self) -> io::Result<Vec<Slot>> {
        let mut slots = vec![Slot::Woken];
        let mut fds = vec![PollFd::new(&self.wake.0, PollFlags::IN)];
        for (index, watcher) in self.clients.iter().enumerate() {
            slots.push(Slot::Client(index));
            fds.push(PollFd::new(
                watcher.client.stream(),
                watcher.client.interest(),
            ));
        }
        // Last, so the clients that have gone give their places back before
        // another is taken.
        if let Some(listener) = self.door.listener() {
            slots.push(Slot::Listener);
            fds.push(PollFd::new(listener, PollFlags::IN));
        }
        // A remainder a `Timespec` cannot hold is no timeout at all, as for a
        // session.
        let timeout = self
            .next_deadline()
            .map(|at| at.saturating_duration_since(Instant::now()))
            .and_then(|left| Timespec::try_from(left).ok());
        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        Ok(slots
            .into_iter()
            .zip(&fds)
            .filter(|(_, fd)| !fd.revents().is_empty())
            .map(|(slot, _)| slot)
            .collect())
    }

    /// The soonest deadline: a request's, a client's last words', or the
    /// listener's return to the poll.
    fn next_deadline(&self) -> Option<Instant> {
        let clients = self.clients.iter();
        self.open
            .iter()
            .filter_map(|held| held.deadline)
            .chain(clients.filter_map(|watcher| watcher.client.last_words()))
            .chain(self.door.resumes())
            .min()
    }

    /// Takes the requests the stack has made, and puts each to the clients that
    /// watch.
    fn take_requests(&mut self) {
        self.wake.clear();
        loop {
            match self.asked.try_recv() {
                Ok(request) => self.ask(request),
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    self.ended = true;
                    return;
                }
            }
        }
    }

    /// Puts `request` to the clients that watch.
    fn ask(&mut self, request: NetStackRequest) {
        // The stack asks again about what ran out of time, so the answer it
        // wants is this one's.
        self.late
            .retain(|held| held.request.suggested() != request.suggested());
        self.made += 1;
        let held = Held {
            id: format!("ask-{}", self.made),
            deadline: Instant::now().checked_add(request.time_left()),
            request,
        };
        self.reporter.offer(Event::asked(
            &held.id,
            Requested::of(&held.id, &held.request),
        ));
        self.tell(&held.line());
        self.open.push(held);
    }

    /// Hands `line` to every client that watches.
    fn tell(&self, line: &[u8]) {
        for watcher in self.clients.iter().filter(|watcher| watcher.watching) {
            watcher.client.answer(line.to_vec());
        }
    }

    /// Says what became of the request `id` about `rule`, on the run's own
    /// stream and to every client that watches.
    fn settled(&self, id: &str, rule: &str, outcome: Outcome) {
        let event = Event::answered(id, rule, outcome);
        self.tell(&event.line());
        self.reporter.offer(event);
    }

    /// Takes the clients waiting that there is a place for; see
    /// [`Door::accept`].
    fn accept(&mut self) {
        let taken = self.door.accept(self.clients.len(), &self.reporter);
        self.clients.extend(taken.into_iter().map(|client| {
            Watcher {
                pid: ferroday_cage::host::peer_pid(client.stream())
                    .ok()
                    .flatten(),
                client,
                watching: false,
                gone: false,
            }
        }));
    }

    /// Reads what client `index` has sent, up to [`BATCH`] messages of it.
    fn read(&mut self, index: usize) {
        for _ in 0..BATCH {
            match self.clients[index].client.next() {
                Heard::Message(message, _) => self.message(index, &message),
                // One that broke the protocol is watched until it has taken
                // the error saying so.
                Heard::Nothing | Heard::Broken => return,
                Heard::Gone => {
                    self.clients[index].gone = true;
                    return;
                }
            }
        }
    }

    /// Serves one message of client `index`'s.
    fn message(&mut self, index: usize, message: &[u8]) {
        if message.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let refused = match Message::parse(message) {
            Ok(Message::Request(request)) => self
                .request(index, &request)
                .map_err(|refusal| (request.id, refusal)),
            Ok(Message::Response(response)) => self
                .response(index, &response)
                .map_err(|refusal| (response.id, refusal)),
            Err(refused) => Err(refused),
        };
        if let Err((id, refusal)) = refused {
            self.clients[index].client.answer(refusal.response(&id));
        }
    }

    /// Serves a request of client `index`'s.
    fn request(&mut self, index: usize, request: &Request) -> Result<(), Refusal> {
        let watcher = &mut self.clients[index];
        match request.method.as_str() {
            "hello" => {
                request.no_params()?;
                watcher
                    .client
                    .answer(result(&request.id, events::release()));
            }
            "watch" => {
                request.no_params()?;
                if watcher.watching {
                    return Err(Refusal::new(
                        "busy",
                        "the connection watches already".to_string(),
                    ));
                }
                watcher.watching = true;
                watcher.client.answer(result(&request.id, json!({})));
                for held in &self.open {
                    watcher.client.answer(held.line());
                }
            }
            other => {
                return Err(Refusal::new(
                    "method-not-found",
                    format!("no method is named {other:?}; the methods are hello and watch"),
                ));
            }
        }
        Ok(())
    }

    /// Takes client `index`'s answer to a request, and settles the request with
    /// it.
    fn response(&mut self, index: usize, response: &Response) -> Result<(), Refusal> {
        let Watcher { watching, pid, .. } = self.clients[index];
        if !watching {
            return Err(Refusal::new(
                "invalid-request",
                "the connection was asked nothing: a client watches before it answers".to_string(),
            ));
        }
        let named = |held: &Held| response.id == held.id.as_str();
        let open = self.open.iter().position(named);
        let late = self.late.iter().position(named);
        if open.or(late).is_none() {
            return Err(Refusal::new(
                "no-such-request",
                "no request of that id waits for an answer: another client's settled it, or the \
                 sandbox has not asked for it again in a long while"
                    .to_string(),
            ));
        }
        // Read before the request is taken, so an answer refused leaves it to
        // the next.
        let Verdict { allow } = response.result_as(EXPECTED)?;
        let held = match (open, late) {
            (Some(at), _) => Some(self.open.remove(at)),
            (None, Some(at)) => self.late.remove(at),
            (None, None) => None,
        };
        if let Some(held) = held {
            self.settle(held, allow, pid);
        }
        Ok(())
    }

    /// Settles `held` as the client that `pid` names answered it.
    fn settle(&mut self, held: Held, allow: bool, pid: Option<u32>) {
        let rule = held.rule();
        // The stack has the answer before anyone is told of it, so an attempt
        // that a client makes on being told is decided by it.
        let outcome = match allow {
            true => {
                held.request.allow();
                Outcome::Allowed(pid)
            }
            false => {
                held.request.refuse();
                Outcome::Refused(pid)
            }
        };
        self.settled(&held.id, &rule, outcome);
        if allow && !self.granted.contains(&rule) {
            self.granted.push(rule);
        }
    }

    /// Acts on every deadline that has passed: a request's, a client's last
    /// words, and the listener's return to the poll.
    fn expire(&mut self) {
        let now = Instant::now();
        let passed = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        while let Some(at) = self.open.iter().position(|held| passed(held.deadline)) {
            let held = self.open.remove(at);
            self.settled(&held.id, &held.rule(), Outcome::Expired);
            self.late.push_back(held);
            // Dropping one whose time is up does nothing more to it.
            if self.late.len() > MAX_LATE {
                self.late.pop_front();
            }
        }
        for watcher in &mut self.clients {
            watcher.gone |= passed(watcher.client.last_words());
        }
        self.door.expire(now);
    }

    /// Lets go of every client that has gone, and ends the connection of one
    /// that sends nothing more and is sent nothing.
    fn sweep(&mut self) {
        self.clients.retain(|watcher| !watcher.gone);
        for watcher in &self.clients {
            if !watcher.client.is_read() && !watcher.watching {
                watcher.client.end();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wake left standing would have every wait return at once.
    #[test]
    fn a_wake_is_seen_until_it_is_cleared() {
        let wake = Wake::new().expect("an eventfd");
        let sent = || {
            let mut fds = [PollFd::new(&wake.0, PollFlags::IN)];
            rustix::event::poll(&mut fds, Some(&Timespec::default())).expect("the poll");
            !fds[0].revents().is_empty()
        };
        assert!(!sent());
        wake.clear();
        assert!(!sent(), "nothing to clear");
        wake.send();
        wake.send();
        assert!(sent());
        wake.clear();
        assert!(!sent(), "one clear takes every wake sent before it");
    }

    /// The text goes to whoever wrote the client, who knows nothing of the types
    /// here.
    #[test]
    fn an_answer_refused_is_told_in_the_protocol_s_own_terms() {
        for result in ["true", "7", "{}", r#"{"allow": 1}"#, r#"{"deny": true}"#] {
            let message = format!(r#"{{"id": "ask-1", "result": {result}}}"#);
            let Ok(Message::Response(response)) = Message::parse(message.as_bytes()) else {
                panic!("{message} is a response");
            };
            let Err(refusal) = response.result_as::<Verdict>(EXPECTED) else {
                panic!("{message} answers nothing");
            };
            let line = refusal.response(&json!("ask-1"));
            let text = String::from_utf8(line).expect("the refusal is text");
            assert!(!text.contains("Verdict"), "{text}");
            assert!(!text.contains("struct"), "{text}");
        }
    }
}
