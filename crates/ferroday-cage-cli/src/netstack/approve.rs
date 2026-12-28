//! `fcage --approve`: the network stack's requests of a run with
//! `--netstack-ask`, put to a person at a terminal.
//!
//! It is one client of the run's socket ([`ask`](super::ask)), on a terminal of
//! the person's own. The sandboxed command writes to another, so nothing it
//! prints can pass for a request. Like `fcage --exec` it has nothing to do with
//! a server that is not its own user's `fcage` ([`session::connect`]).
//!
//! Requests are put one at a time, those in their time first, and `y` or `n`
//! answers the one shown. The person is shown the request's `text`, held to
//! what a terminal may be sent as every [`Line`] is, since the sandbox chooses
//! the names in it.
//!
//! # What counts as an answer
//!
//! A request can go, and another take its place, while an answer is being
//! typed, so a line answers a request only where it cannot have been meant for
//! another:
//!
//! - It is read from a terminal, which both standard input and output must be.
//!   `yes | fcage --approve` would otherwise allow everything unread. That
//!   prevents an accident and bounds nobody: a program can open a terminal, or
//!   speak the protocol.
//! - It was typed after the request was shown. What the terminal holds from
//!   before is discarded first.
//! - The request shown stays until it is answered. One whose time runs out does
//!   too, since an answer still counts for the sandbox's next attempt, and one
//!   the stack makes again takes the place of the one it repeats, which asks
//!   the same.
//! - Where another client answers first, the line typed next is dropped
//!   whatever it says, and only then is another request shown.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::termios::QueueSelector;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ask::MAX_LATE;
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::line::Line;
use crate::session::{self, Framed, Reader};
use crate::{output, terminal};

/// The client, as its refusals of a server name it.
const CALLER: session::Caller = session::Caller {
    flag: "--approve",
    server: "run",
    socket: "the socket --netstack-ask names",
    trusts: "a run's requests are answered by the user who runs it",
    withheld: "is answered nothing",
};

/// The id of the client's one request, its `watch`.
const WATCH_ID: u64 = 1;

/// The longest line a terminal hands over, its newline included. A shorter
/// buffer would read a long line's end as a line of its own.
const TERMINAL_LINE: usize = 4096;

/// Puts the requests of the run that asks on `socket` to the person at the
/// terminal until the run closes the connection or the person ends the input,
/// and returns what `fcage --approve` exits with.
pub(crate) fn run(socket: &Path) -> ExitCode {
    if !terminal::has_a_person() {
        return fail(format_args!(
            "--approve reads its answers from a person: standard input and standard output must \
             both be a terminal. A program connects to the socket itself"
        ));
    }
    let outcome =
        session::connect(&CALLER, socket).and_then(|stream| Approval::default().hold(&stream));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(fault) => fail(Diagnostic(fault)),
    }
}

/// A request that can be answered.
struct Request {
    /// What the run calls it.
    id: String,
    /// The rule an answer allows or refuses.
    rule: String,
    /// What the run says of it.
    text: Line,
    /// What the run said once its time ran out, where it has.
    expired: Option<Line>,
}

impl Request {
    /// The prompt an answer is typed at.
    fn prompt(&self) -> Line {
        Line::of(format_args!(
            "fcage: {}: allow {} for the rest of the run? [y/n] ",
            self.id, self.rule
        ))
    }
}

/// What the next line typed is taken for.
#[derive(Debug, Default, PartialEq, Eq)]
enum Facing {
    /// Nothing: no request is shown.
    #[default]
    Nothing,
    /// The answer to the request with this id, which is shown.
    Request(String),
    /// Nothing: the request with this id is answered, and the run has yet to
    /// say what came of it.
    Answered(String),
    /// Nothing, though it may be meant for a request: the one shown was settled
    /// by another client. `said` is whether the person has been told that a
    /// line brings the next.
    Withdrawn { said: bool },
}

/// A request in the run's words, whose other members are the run's to add to.
#[derive(Deserialize)]
struct Asked {
    id: String,
    params: AskedParams,
}

/// What is asked, as far as a person is shown it.
#[derive(Deserialize)]
struct AskedParams {
    rule: String,
    text: String,
}

/// An `answered` event: what became of a request.
#[derive(Deserialize)]
struct Settled {
    id: String,
    outcome: String,
    text: String,
}

/// The requests a person is asked to answer, and what is still to be shown of
/// them.
#[derive(Default)]
struct Approval {
    /// The requests that can be answered, oldest first.
    requests: Vec<Request>,
    facing: Facing,
    /// The lines to show.
    lines: Vec<Line>,
    /// The prompt to show after them.
    prompt: Option<Line>,
    /// Whether the terminal's cursor stands behind a prompt.
    at_prompt: bool,
}

impl Approval {
    /// Watches the run at the other end of `stream`, and puts its requests to
    /// the person, until either is done.
    fn hold(mut self, stream: &UnixStream) -> Result<(), Fault> {
        send(stream, &json!({"id": WATCH_ID, "method": "watch"}))?;
        let mut reader = Reader::default();
        loop {
            self.show()?;
            let stdin = rustix::stdio::stdin();
            let mut fds = [
                PollFd::new(&stdin, PollFlags::IN),
                PollFd::new(stream, PollFlags::IN),
            ];
            match rustix::event::poll(&mut fds, None) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => return Err(failed("waiting on the run", &errno.into())),
            }
            let [typed, sent] = fds.map(|fd| !fd.revents().is_empty());
            // First, so an answer typed before the run's news is shown is taken
            // for the request it was typed at.
            if typed {
                match read_line()? {
                    Typed::Line(line) => {
                        if let Some((id, allow)) = self.typed(&line) {
                            send(stream, &json!({"id": id, "result": {"allow": allow}}))?;
                        }
                    }
                    Typed::Nothing => {}
                    Typed::End => {
                        self.break_line();
                        return Ok(());
                    }
                }
            }
            if sent && self.read(&mut reader, stream)? {
                self.prompt = None;
                self.lines.push(Line::of(
                    "fcage: the run closed the connection, as it does when it ends",
                ));
                return self.show();
            }
            self.face();
        }
    }

    /// Takes every message the run has sent, and answers whether it has closed
    /// the connection.
    fn read(&mut self, reader: &mut Reader, stream: &UnixStream) -> Result<bool, Fault> {
        loop {
            match reader.next(stream) {
                // The protocol passes a client of this socket no descriptor,
                // and one that comes all the same is closed.
                Ok(Framed::Message(message, _)) => self.take(&message)?,
                Ok(Framed::Pending) => return Ok(false),
                Ok(Framed::Closed) => return Ok(true),
                Ok(Framed::Refused(why)) => return Err(unexpected(why)),
                // It closed with an answer of this client's unread.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(true),
                Err(error) => return Err(failed("reading what the run asks", &error)),
            }
        }
    }

    /// Takes one message of the run's. One of a kind this client does not know
    /// is passed over, as the protocol has a reader do.
    fn take(&mut self, message: &[u8]) -> Result<(), Fault> {
        let message: Value =
            serde_json::from_slice(message).map_err(|error| unexpected(&error.to_string()))?;
        if message["event"] == "answered" {
            self.settled(read_as(message)?);
        } else if message["method"] == "allow-destination" {
            self.asked(read_as(message)?);
        } else if message.get("error").is_some() {
            return self.refused(&message["id"], &message["error"]);
        } else if message.get("result").is_some() {
            self.lines.push(Line::of(
                "fcage: waiting for what the run asks about; end with ^D",
            ));
        }
        Ok(())
    }

    /// Takes a request. One about the rule of another repeats it, once that
    /// one's time has run out, and takes its place.
    fn asked(&mut self, asked: Asked) {
        let request = Request {
            id: asked.id,
            rule: asked.params.rule,
            text: Line::of(asked.params.text),
            expired: None,
        };
        let repeats = self
            .requests
            .iter()
            .position(|held| held.rule == request.rule);
        if let Some(at) = repeats {
            let repeated = self.requests.remove(at);
            self.requests.push(request);
            if self.facing == Facing::Request(repeated.id) {
                self.put(self.requests.len() - 1);
            }
        } else {
            self.requests.push(request);
        }
    }

    /// Takes what became of a request. Of one that was not shown nothing is
    /// said.
    fn settled(&mut self, settled: Settled) {
        let Some(at) = self.requests.iter().position(|held| held.id == settled.id) else {
            return;
        };
        let text = Line::of(settled.text);
        let shown = self.facing == Facing::Request(settled.id.clone());
        if settled.outcome == "unanswered" {
            self.requests[at].expired = Some(text.clone());
            if shown {
                self.lines.push(text);
                self.prompt = Some(self.requests[at].prompt());
            }
            self.let_go();
            return;
        }
        self.requests.remove(at);
        if shown {
            self.lines.push(text);
            self.withdraw();
        } else if self.facing == Facing::Answered(settled.id) {
            self.lines.push(text);
            self.facing = Facing::Nothing;
        }
    }

    /// Lets go of the oldest request past its time where the run has, which
    /// keeps [`MAX_LATE`] of them.
    fn let_go(&mut self) {
        let late = |held: &Request| held.expired.is_some();
        if self.requests.iter().filter(|held| late(held)).count() <= MAX_LATE {
            return;
        }
        if let Some(at) = self.requests.iter().position(late) {
            let gone = self.requests.remove(at);
            if self.facing == Facing::Request(gone.id.clone()) {
                self.lines.push(Line::of(format_args!(
                    "fcage: {}: the run no longer takes an answer",
                    gone.id
                )));
                self.withdraw();
            }
        }
    }

    /// Takes back the request shown, which a line being typed may be meant for.
    fn withdraw(&mut self) {
        self.prompt = None;
        self.facing = Facing::Withdrawn { said: false };
    }

    /// Takes the run's refusal of the message `id` names: of an answer that
    /// came too late to count, or of this client.
    fn refused(&mut self, id: &Value, error: &Value) -> Result<(), Fault> {
        let why = error["text"].as_str().unwrap_or("it gave no reason");
        match &self.facing {
            Facing::Answered(answered) if id == answered => {
                self.requests.retain(|held| held.id != *answered);
                self.lines
                    .push(Line::of(format_args!("fcage: {answered}: {why}")));
                self.facing = Facing::Nothing;
                Ok(())
            }
            _ if id.is_null() || *id == WATCH_ID => Err(Fault::plain(
                "fcage",
                format!("the server refused to put requests to this client: {why}"),
            )),
            // The refusal of an answer another client's came before, which its
            // `answered` has said.
            _ => Ok(()),
        }
    }

    /// Takes a line typed, and returns the request it answers and whether it
    /// allows it, where it answers one.
    fn typed(&mut self, line: &[u8]) -> Option<(String, bool)> {
        self.at_prompt = false;
        match &self.facing {
            Facing::Request(id) => {
                let id = id.clone();
                let Some(allow) = answer(line) else {
                    self.prompt = self
                        .requests
                        .iter()
                        .find(|held| held.id == id)
                        .map(Request::prompt);
                    return None;
                };
                self.facing = Facing::Answered(id.clone());
                Some((id, allow))
            }
            Facing::Withdrawn { .. } => {
                self.facing = Facing::Nothing;
                None
            }
            Facing::Nothing | Facing::Answered(_) => None,
        }
    }

    /// Shows the next request, where the person is free to answer it: the
    /// oldest in its time, and otherwise the oldest.
    fn face(&mut self) {
        let in_time = self.requests.iter().position(|held| held.expired.is_none());
        let Some(at) = in_time.or((!self.requests.is_empty()).then_some(0)) else {
            return;
        };
        match &mut self.facing {
            Facing::Nothing => self.put(at),
            Facing::Withdrawn { said } if !*said => {
                *said = true;
                self.prompt = Some(Line::of(
                    "fcage: another request waits; press Enter to see it ",
                ));
            }
            _ => {}
        }
    }

    /// Shows the request at `at`, which the next line answers.
    fn put(&mut self, at: usize) {
        let request = &self.requests[at];
        self.lines.push(request.text.clone());
        self.lines.extend(request.expired.clone());
        self.prompt = Some(request.prompt());
        self.facing = Facing::Request(request.id.clone());
    }

    /// Writes the lines and the prompt there are to show, on lines of their own.
    ///
    /// What was typed before a prompt is no answer to it, so the terminal is
    /// made to forget it first.
    fn show(&mut self) -> Result<(), Fault> {
        if self.lines.is_empty() && self.prompt.is_none() {
            return Ok(());
        }
        self.break_line();
        let mut out = io::stdout().lock();
        // A terminal that has gone is read as the end of its input.
        for line in self.lines.drain(..) {
            let _ = output::say_to(&mut out, &line);
        }
        if let Some(prompt) = self.prompt.take() {
            rustix::termios::tcflush(rustix::stdio::stdin(), QueueSelector::IFlush).map_err(
                |errno| {
                    failed(
                        "discarding what was typed before a request was shown",
                        &errno.into(),
                    )
                },
            )?;
            let _ = output::pass_to(&mut out, prompt.as_str().as_bytes());
            self.at_prompt = true;
        }
        Ok(())
    }

    /// Ends the line a prompt stands on, where the cursor is behind one.
    fn break_line(&mut self) {
        if std::mem::take(&mut self.at_prompt) {
            let _ = output::pass_to(&mut io::stdout().lock(), b"\n");
        }
    }
}

/// Whether `line`, as it was typed, allows a request or refuses it; `None`
/// where it says neither, as one its newline did not end does.
fn answer(line: &[u8]) -> Option<bool> {
    let said = line.strip_suffix(b"\n")?.trim_ascii();
    let is = |words: [&str; 2]| {
        words
            .iter()
            .any(|word| said.eq_ignore_ascii_case(word.as_bytes()))
    };
    match (is(["y", "yes"]), is(["n", "no"])) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

/// What a read of the terminal came to.
enum Typed {
    /// A line, with its newline where it has one.
    Line(Vec<u8>),
    /// Nothing, for a signal's sake.
    Nothing,
    /// The end: `^D` on a line of its own, or a terminal that has gone.
    End,
}

/// Reads the line the terminal has ready, which one read hands over whole.
fn read_line() -> Result<Typed, Fault> {
    let mut line = vec![0; TERMINAL_LINE];
    match rustix::io::read(rustix::stdio::stdin(), &mut line) {
        Ok(0) | Err(Errno::IO) => Ok(Typed::End),
        Ok(read) => {
            line.truncate(read);
            Ok(Typed::Line(line))
        }
        Err(Errno::INTR) => Ok(Typed::Nothing),
        Err(errno) => Err(failed("reading the terminal", &errno.into())),
    }
}

/// Sends the run `message`.
fn send(stream: &UnixStream, message: &Value) -> Result<(), Fault> {
    session::send_to_server(stream, &session::line(message), &[])
        .map_err(|error| failed("sending to the run", &error))
}

/// `message`, read as `T`.
fn read_as<T: for<'de> Deserialize<'de>>(message: Value) -> Result<T, Fault> {
    T::deserialize(message).map_err(|error| unexpected(&error.to_string()))
}

/// The failure of a message the client cannot read.
fn unexpected(why: &str) -> Fault {
    Fault::plain(
        "fcage",
        format!("the run sent a message that cannot be read: {why}"),
    )
}

/// The client's own failure, met while `doing` something.
fn failed(doing: &str, error: &io::Error) -> Fault {
    Fault::doing("fcage", doing, error)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The run's request `id` about `rule`.
    fn asks(id: &str, rule: &str) -> Value {
        json!({"id": id, "method": "allow-destination", "params": {
            "rule": rule, "expires-in": 120, "text": format!("fcage: {id}: asks for {rule}"),
        }})
    }

    /// What the run says became of the request `id`.
    fn answered(id: &str, outcome: &str) -> Value {
        json!({"event": "answered", "id": id, "rule": "r", "outcome": outcome,
            "text": format!("fcage: {id}: {outcome}")})
    }

    /// A person's side of a conversation, without a terminal.
    #[derive(Default)]
    struct Person(Approval);

    impl Person {
        /// Takes `messages` as one read of the connection does, and returns
        /// what is then shown: the lines, and the prompt last.
        fn hears(&mut self, messages: &[Value]) -> Vec<String> {
            for message in messages {
                let message = serde_json::to_vec(message).expect("JSON");
                assert!(self.0.take(&message).is_ok(), "the message is taken");
            }
            self.shown()
        }

        /// Types `line`, and returns the answer sent and what is then shown.
        fn types(&mut self, line: &str) -> (Option<(String, bool)>, Vec<String>) {
            let sent = self.0.typed(format!("{line}\n").as_bytes());
            (sent, self.shown())
        }

        fn shown(&mut self) -> Vec<String> {
            self.0.face();
            let lines = self.0.lines.drain(..).chain(self.0.prompt.take());
            lines.map(|line| line.as_str().to_string()).collect()
        }
    }

    /// The prompt of the request `id` about `rule`.
    fn prompt(id: &str, rule: &str) -> String {
        format!("fcage: {id}: allow {rule} for the rest of the run? [y/n] ")
    }

    /// The answer `allow` to the request `id`.
    fn to(id: &str, allow: bool) -> Option<(String, bool)> {
        Some((id.to_string(), allow))
    }

    const GO_ON: &str = "fcage: another request waits; press Enter to see it ";

    #[test]
    fn an_answer_is_yes_or_no_and_a_whole_line() {
        for (line, expected) in [
            ("y\n", Some(true)),
            (" YES \n", Some(true)),
            ("n\n", Some(false)),
            ("No\n", Some(false)),
            ("\n", None),
            ("yn\n", None),
            ("y y\n", None),
            ("yess\n", None),
            // What `^D` hands over in the middle of a line.
            ("y", None),
            ("", None),
        ] {
            assert_eq!(answer(line.as_bytes()), expected, "{line:?}");
        }
    }

    #[test]
    fn requests_are_put_one_at_a_time_and_each_once_the_last_is_settled() {
        let mut person = Person::default();
        assert_eq!(
            person.hears(&[asks("ask-1", "a.example"), asks("ask-2", "b.example")]),
            [
                "fcage: ask-1: asks for a.example",
                &prompt("ask-1", "a.example")
            ]
        );
        assert_eq!(person.hears(&[asks("ask-3", "c.example")]), [""; 0]);
        // What says neither leaves the request.
        assert_eq!(
            person.types("maybe"),
            (None, vec![prompt("ask-1", "a.example")])
        );
        assert_eq!(person.types("y"), (to("ask-1", true), vec![]));
        // Until the run has said what came of it, a line answers nothing.
        assert_eq!(person.types("y"), (None, vec![]));
        assert_eq!(
            person.hears(&[answered("ask-1", "allowed")]),
            [
                "fcage: ask-1: allowed",
                "fcage: ask-2: asks for b.example",
                &prompt("ask-2", "b.example")
            ]
        );
        assert_eq!(person.types("n"), (to("ask-2", false), vec![]));
    }

    #[test]
    fn a_line_after_another_client_s_answer_is_for_no_request() {
        let mut person = Person::default();
        person.hears(&[asks("ask-1", "a.example"), asks("ask-2", "b.example")]);
        // One that was never shown goes without a word.
        assert_eq!(person.hears(&[answered("ask-2", "refused")]), [""; 0]);
        assert_eq!(
            person.hears(&[answered("ask-1", "allowed")]),
            ["fcage: ask-1: allowed"]
        );
        // The next is announced once, and not shown before a line has come.
        assert_eq!(person.hears(&[asks("ask-3", "c.example")]), [GO_ON]);
        assert_eq!(person.hears(&[asks("ask-4", "d.example")]), [""; 0]);
        assert_eq!(
            person.types("y"),
            (
                None,
                vec![
                    "fcage: ask-3: asks for c.example".to_string(),
                    prompt("ask-3", "c.example")
                ]
            )
        );
        assert_eq!(person.types("y").0, to("ask-3", true));

        // A line typed with nothing waiting is the one that is dropped.
        let mut person = Person::default();
        person.hears(&[asks("ask-1", "a.example")]);
        person.hears(&[answered("ask-1", "refused")]);
        assert_eq!(person.types("y"), (None, vec![]));
        assert_eq!(person.hears(&[asks("ask-2", "b.example")]).len(), 2);
    }

    #[test]
    fn a_request_past_its_time_stays_until_it_is_made_again() {
        let mut person = Person::default();
        person.hears(&[asks("ask-1", "a.example"), asks("ask-2", "b.example")]);
        assert_eq!(
            person.hears(&[answered("ask-1", "unanswered")]),
            ["fcage: ask-1: unanswered", &prompt("ask-1", "a.example")]
        );
        // Made again, it asks the same, so the next line answers it.
        assert_eq!(
            person.hears(&[asks("ask-3", "a.example")]),
            [
                "fcage: ask-3: asks for a.example",
                &prompt("ask-3", "a.example")
            ]
        );
        assert_eq!(person.types("n").0, to("ask-3", false));

        // One in its time goes before one past it, which says that it is.
        let mut person = Person::default();
        person.hears(&[
            asks("ask-1", "a.example"),
            asks("ask-2", "b.example"),
            asks("ask-3", "c.example"),
        ]);
        person.hears(&[answered("ask-2", "unanswered")]);
        person.types("y");
        let shown = person.hears(&[answered("ask-1", "allowed")]);
        assert_eq!(shown[2], prompt("ask-3", "c.example"), "{shown:?}");
        person.types("y");
        assert_eq!(
            person.hears(&[answered("ask-3", "allowed")]),
            [
                "fcage: ask-3: allowed",
                "fcage: ask-2: asks for b.example",
                "fcage: ask-2: unanswered",
                &prompt("ask-2", "b.example")
            ]
        );
    }

    #[test]
    fn a_request_the_run_let_go_of_is_no_longer_put() {
        let mut person = Person::default();
        let id = |at: usize| format!("ask-{at}");
        for at in 0..=MAX_LATE {
            person.hears(&[asks(&id(at), &format!("{at}.example"))]);
        }
        for at in 0..MAX_LATE {
            person.hears(&[answered(&id(at), "unanswered")]);
        }
        assert_eq!(person.0.requests.len(), MAX_LATE + 1);
        assert_eq!(person.0.facing, Facing::Request(id(0)));
        assert_eq!(
            person.hears(&[answered(&id(MAX_LATE), "unanswered")]),
            ["fcage: ask-0: the run no longer takes an answer", GO_ON]
        );
        assert_eq!(person.0.requests.len(), MAX_LATE);
        let (sent, shown) = person.types("y");
        assert_eq!(sent, None);
        assert_eq!(shown[2], prompt("ask-1", "1.example"), "{shown:?}");
    }

    #[test]
    fn an_answer_that_came_too_late_is_said_and_the_next_request_put() {
        let refusal = |id: Value| json!({"id": id, "error": {"code": "c", "text": "too late"}});
        let mut person = Person::default();
        person.hears(&[asks("ask-1", "a.example"), asks("ask-2", "b.example")]);
        person.types("y");
        let shown = person.hears(&[refusal(json!("ask-1"))]);
        assert_eq!(shown[0], "fcage: ask-1: too late");
        assert_eq!(shown[2], prompt("ask-2", "b.example"), "{shown:?}");

        // Another client's came first, and its event says all there is to say.
        person.types("y");
        let shown = person.hears(&[answered("ask-2", "refused"), refusal(json!("ask-2"))]);
        assert_eq!(shown, ["fcage: ask-2: refused"]);
        // That refusal can come once the next request is answered, and is not
        // of that answer.
        person.hears(&[asks("ask-3", "c.example")]);
        assert_eq!(person.types("y").0, to("ask-3", true));
        assert_eq!(person.hears(&[refusal(json!("ask-2"))]), [""; 0]);
        assert_eq!(
            person.hears(&[answered("ask-3", "allowed")]),
            ["fcage: ask-3: allowed"]
        );

        // One of the client itself ends it.
        for id in [Value::Null, json!(WATCH_ID)] {
            let message = serde_json::to_vec(&refusal(id)).expect("JSON");
            let fault = person.0.take(&message).expect_err("the client is refused");
            assert!(fault.message.ends_with("this client: too late"));
        }
    }

    #[test]
    fn what_the_run_adds_is_passed_over_and_what_cannot_be_read_ends_the_client() {
        let mut person = Person::default();
        let other = [
            json!({"event": "other", "id": 1}),
            json!({"id": "x", "method": "other", "params": {}}),
            json!({"other": true}),
            answered("ask-9", "allowed"),
        ];
        assert_eq!(person.hears(&other), [""; 0]);
        for message in [
            "not JSON",
            r#"{"id": "ask-1", "method": "allow-destination", "params": {"text": "t"}}"#,
            r#"{"event": "answered", "id": "ask-1"}"#,
        ] {
            assert!(person.0.take(message.as_bytes()).is_err(), "{message}");
        }
    }

    /// A run that ends with an answer on its way to it has ended all the same,
    /// and what it said before that is taken.
    #[test]
    fn a_run_that_ends_with_an_answer_unread_has_ended() {
        let (stream, run) = UnixStream::pair().expect("a socket pair");
        send(&stream, &json!({"id": "ask-1", "result": {"allow": true}})).expect("it is sent");
        let last = session::line(&asks("ask-2", "b.example"));
        session::send_message(&run, &last, &[]).expect("the run's last words are sent");
        drop(run);
        let mut approval = Approval::default();
        let mut reader = Reader::default();
        // A test beside this one that forks holds a copy of the run's end until
        // its child executes, and the connection ends once no copy is left.
        ferroday_cage_testkit::wait::until(Duration::from_secs(60), "the end", || {
            approval.read(&mut reader, &stream).expect("no failure")
        });
        assert_eq!(approval.requests.len(), 1);
    }

    /// The names in a request are the sandbox's, and its text the server's.
    #[test]
    fn a_request_writes_no_control_character_to_the_terminal() {
        let mut person = Person::default();
        let shown = person.hears(&[asks("ask-1", "a\u{1b}[2K\r\n.example")]);
        for line in &shown {
            let further: Vec<&str> = line.split('\n').skip(1).collect();
            assert!(
                further.iter().all(|line| line.starts_with("  ")),
                "{line:?}"
            );
            assert!(
                !line.replace('\n', "").contains(char::is_control),
                "{line:?}"
            );
        }
    }
}
