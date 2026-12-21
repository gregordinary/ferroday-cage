//! `fcage --exec`: a command run in the sandbox an `fcage --serve` session
//! holds, with this process's standard streams as its own.
//!
//! The client connects to the session's socket, sends one `exec` request with
//! its standard streams passed as descriptors, and waits for the answer. It
//! passes them only to a server of its own user, in its own user namespace, as
//! the server serves only such a client; see [`session`]. Whatever listens at
//! a path is otherwise handed the client's input, its output and its terminal:
//! another user's process, where the path names a directory others write, or a
//! sandbox's, where one is bound into it. The
//! command reads the client's input and writes its output with nothing between
//! them, as a launch's command does. A stream that is a file is relayed through
//! a pipe instead, for the reason [`streams`] gives, and the session refuses
//! one passed as it is.
//!
//! `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` sent to the client are forwarded
//! to the command as `signal` requests, so a `^C` at the client's terminal
//! reaches the command. Each one is, however many come: a program that drives a
//! command through the client may interrupt it as often as it likes, so the
//! client takes none of them for a request to end it. A command that answers
//! none of the four is ended by ending the client with `SIGKILL`, which closes
//! the connection. The client reads its signals as data, as a session's server
//! does, and drops the others of the relay's set, so `^Z` does not stop it.
//!
//! With `--terminal` the command runs on a pseudoterminal of its own instead,
//! which the session allocates in the sandbox at the size of the client's
//! terminal. The session hands the terminal's primary to the client with the
//! exec's `started`, and the client relays its own terminal to it as a launch
//! with `--terminal` does, through the same relay: raw mode and its
//! restoration, the window's size, and a stop and a continue are the
//! client's, so its terminal is restored whatever becomes of the session. A
//! typed `^C` is then a byte of the command's terminal, and one of the four
//! signals comes only from outside. The first is forwarded, and a second kills
//! the command, as a launch's relay does. The client holds the only copy of the
//! primary, so its end hangs the terminal up.
//!
//! The client exits as the command did, with 124 where its timeout expired,
//! and with 125 for a failure of its own: a session it cannot reach, a server
//! it passes nothing to, or a connection that ends before the answer. An exec
//! the session could not start exits as a launch failing so would, with 127 for
//! a command that does not exist, and one it refuses exits 125. The client's
//! death closes the connection, and the session then ends the command:
//! `SIGTERM`, and a kill past the grace.
//!
//! What it says is what a launch says: the exec's events as they arrive,
//! `started` and the seccomp filter's reports among them, and then `exited` or
//! `failed`, on `--events`' stream, and otherwise each one's line on standard
//! error. A `failed` for an exec the session refused names the refusal by the
//! protocol's code for it, such as `ending`, beside the names a launch's takes.

use std::io;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::Pty;
use ferroday_cage::relay::{Remote, Signals};
use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process::Signal;
use serde_json::{Map, Value, json};

use crate::events::Fault;
use crate::exit::{Diagnostic, FAILED, Failure, fail};
use crate::output;
use crate::session::{self, Disposition, ExecParams, Framed, Reader, TerminalParams};
use crate::streams::{self, StreamRelay};
use crate::terminal;

/// The signals the client forwards to the command.
const FORWARDED: [Signal; 4] = [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT];

/// The id of the client's one `exec` request. Each `signal` request takes the
/// number after the last one sent.
const EXEC_ID: u64 = 1;

/// What `fcage --exec` runs, and where.
pub struct Call {
    /// The session's socket, as `--exec` names it.
    pub socket: PathBuf,
    /// The request's parameters, each stream the client passes `passed`.
    pub params: ExecParams,
    /// `--terminal`: the command runs on a terminal of its own, which the
    /// client relays its own to, and passes no stream.
    pub terminal: bool,
}

/// How the session answered the exec.
enum Answer {
    /// The command ended: an `exited` event's members.
    Ended(Map<String, Value>),
    /// The command did not run: the response's error.
    Refused(Map<String, Value>),
}

/// Runs `call`, and returns what `fcage --exec` exits with.
pub fn run(call: Call) -> ExitCode {
    // Blocked before any thread of the client's exists, so each inherits the
    // mask and a signal to forward reaches the client's poll, rather than
    // ending the client and, with its connection, the command.
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(error) => return fail(error),
    };
    if call.terminal {
        return run_on_a_terminal(call, &signals);
    }
    let params = &call.params;
    let inherited = [params.stdin, params.stdout, params.stderr]
        .map(|disposition| disposition == Disposition::Passed);
    let judged = match streams::Judged::streams(inherited) {
        Ok(judged) => judged,
        Err(error) => return fail(error),
    };
    // Connected before a relay starts, so a session that cannot be reached
    // leaves the client's input unread.
    let stream = match connect(&call.socket) {
        Ok(stream) => stream,
        Err(fault) => return fail(Diagnostic(fault)),
    };
    let mut relay = match judged.start() {
        Ok(relay) => relay,
        Err(error) => return fail(error),
    };
    let answer = match passed_streams(&mut relay, inherited) {
        Ok(passed) => send_exec(&stream, params, passed)
            .and_then(|()| Conversation::new(&stream, false).converse(&signals)),
        Err(error) => Err(lost(Fault::doing(
            "fcage",
            "passing the standard streams",
            &error,
        ))),
    };
    // The connection's close is what ends a command the client gave up on.
    drop(stream);
    let undelivered = relay.finish();
    let code = conclude(answer);
    crate::exit::undelivered_code(&undelivered).unwrap_or(code)
}

/// Runs `call` on a terminal of the command's own, relayed to the client's,
/// and returns what `fcage --exec` exits with.
///
/// The terminal starts at the size of the client's own, read here as a launch
/// reads it, and at the library's default where the client has none.
fn run_on_a_terminal(mut call: Call, signals: &Signals) -> ExitCode {
    let (rows, cols) = terminal::terminal_for_caller().get_size();
    call.params.terminal = Some(TerminalParams {
        rows: Some(rows),
        cols: Some(cols),
    });
    let stream = match connect(&call.socket) {
        Ok(stream) => stream,
        Err(fault) => return fail(Diagnostic(fault)),
    };
    let answer = send_exec(&stream, &call.params, Vec::new())
        .and_then(|()| Conversation::new(&stream, true).converse_on_a_terminal(signals));
    // The connection's close is what ends a command the client gave up on.
    drop(stream);
    conclude(answer)
}

/// Connects to the session's socket at `path`, through a descriptor of its
/// directory, as the server binds it, so a path longer than a socket's address
/// is reached all the same. A server the client passes nothing to is refused;
/// see [`check_server`].
fn connect(path: &Path) -> Result<UnixStream, Fault> {
    let refused = |what: &str| Fault::plain("fcage", format!("--exec {}: {what}", path.display()));
    let failed =
        |err: &io::Error| Fault::doing("fcage", format!("connecting to {}", path.display()), err);
    let (parent, name) = session::place(path)
        .ok_or_else(|| refused("the path names no socket; give the socket a session serves on"))?;
    let directory = session::open_directory(parent)
        .map_err(|err| Fault::doing("fcage", format_args!("opening {}", parent.display()), &err))?;
    // Held until the connect has been asked.
    let (_entry, address) = session::socket_in(&directory, name).map_err(|err| {
        match err.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => refused("no session serves there"),
            _ => failed(&err),
        }
    })?;
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| {
        Fault::doing(
            "fcage",
            "connecting to the session",
            &io::Error::from(errno),
        )
    })?;
    rustix::net::connect(&socket, &address).map_err(|errno| match errno {
        Errno::CONNREFUSED => {
            refused("nothing listens there: the session has ended or not yet begun")
        }
        errno => failed(&io::Error::from(errno)),
    })?;
    let stream = UnixStream::from(socket);
    check_server(path, &stream)?;
    Ok(stream)
}

/// Refuses a server of another user's, or in another user namespace than the
/// client's.
///
/// The server holds its clients to the same: its socket is its user's alone, in
/// a directory only that user writes, and it asks each client's user namespace.
/// Root reaches any socket, and is held to this as any user is: a root client's
/// streams are the more worth keeping from a server another user runs.
fn check_server(path: &Path, stream: &UnixStream) -> Result<(), Fault> {
    let refused =
        |what: String| Fault::plain("fcage", format!("--exec {}: {what}", path.display()));
    let unread = |error: &io::Error| {
        Fault::doing(
            "fcage",
            format!(
                "--exec {}: asking which process serves there",
                path.display()
            ),
            error,
        )
    };
    let user = rustix::process::geteuid().as_raw();
    let serving = ferroday_cage::host::peer_uid(stream).map_err(|error| unread(&error))?;
    if serving != user {
        return Err(refused(format!(
            "uid {serving} serves there, and fcage's user is uid {user}; a session is used by the \
             user that serves it, since its server is passed the client's standard streams"
        )));
    }
    match ferroday_cage::host::peer_in_own_user_namespace(stream) {
        Ok(true) => Ok(()),
        Ok(false) => Err(refused(
            "the process that serves there runs in another user namespace, as a sandbox's process \
             does, and is passed nothing"
                .to_string(),
        )),
        Err(error) => Err(unread(&error)),
    }
}

/// The descriptors the request passes, in stream order: each relayed stream's
/// pipe, and each other inherited stream as the client holds it.
fn passed_streams(relay: &mut StreamRelay, inherited: [bool; 3]) -> io::Result<Vec<OwnedFd>> {
    relay
        .take_replacements()
        .into_iter()
        .zip(streams::own_streams())
        .zip(inherited)
        .filter(|(_, inherited)| *inherited)
        .map(|((replacement, own), _)| replacement.map_or_else(|| own.try_clone_to_owned(), Ok))
        .collect()
}

/// Sends the `exec` request with `passed` attached, and closes the client's
/// copies, so a relay's pipe reaches its end once the command closes its own.
///
/// A session that closed the connection first is not a failure to send: it has
/// said why, as it says it to a connection it does not serve, or has ended, and
/// either is read as its answer.
fn send_exec(
    stream: &UnixStream,
    params: &ExecParams,
    passed: Vec<OwnedFd>,
) -> Result<(), Failure> {
    let params = serde_json::to_value(params).unwrap_or(Value::Null);
    let line = session::line(&json!({"id": EXEC_ID, "method": "exec", "params": params}));
    let fds: Vec<BorrowedFd<'_>> = passed.iter().map(AsFd::as_fd).collect();
    match session::send_message(stream, &line, &fds) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        sent => sent.map_err(|error| {
            lost(Fault::doing(
                "fcage",
                "sending the request to the session",
                &error,
            ))
        }),
    }
}

/// The client's side of its connection, from the `exec` it sent to the
/// answer.
struct Conversation<'a> {
    /// The connection.
    stream: &'a UnixStream,
    /// What has arrived of the message being read.
    reader: Reader,
    /// The id the next `signal` request takes.
    next_id: u64,
    /// Whether the command runs on a terminal the client relays its own to.
    on_a_terminal: bool,
    /// Whether the exec's `started` is still to hand over a terminal.
    awaits_terminal: bool,
    /// Whether a signal has been forwarded to a command on a terminal, which a
    /// further one kills.
    interrupted: bool,
    /// The terminal's primary, from its arrival until it is relayed.
    terminal: Option<OwnedFd>,
    /// How the conversation ended, once it has: the session's answer to the
    /// exec, or the client's own failure.
    outcome: Option<Result<Answer, Failure>>,
}

impl<'a> Conversation<'a> {
    /// A conversation about the exec just sent on `stream`, which asked for a
    /// terminal where `terminal`.
    fn new(stream: &'a UnixStream, terminal: bool) -> Conversation<'a> {
        Conversation {
            stream,
            reader: Reader::default(),
            next_id: EXEC_ID + 1,
            on_a_terminal: terminal,
            awaits_terminal: terminal,
            interrupted: false,
            terminal: None,
            outcome: None,
        }
    }

    /// Waits for the exec's answer, saying its events as they come and
    /// forwarding the signals the client receives meanwhile.
    fn converse(mut self, signals: &Signals) -> Result<Answer, Failure> {
        self.wait_until(signals, |_| false);
        self.ended()
    }

    /// [`converse`](Self::converse) for an exec on a terminal: once the
    /// session has handed the terminal over, relays the client's own to it
    /// until the exec is answered or the terminal closes, and then waits for
    /// the answer where it has not come.
    fn converse_on_a_terminal(mut self, signals: &Signals) -> Result<Answer, Failure> {
        self.wait_until(signals, |conversation| conversation.terminal.is_some());
        if let Some(primary) = self.terminal.take() {
            let pty = Pty::try_from(primary).map_err(|error| {
                lost(Fault::doing(
                    "fcage",
                    "taking the terminal the session handed over",
                    &error,
                ))
            })?;
            // Dropped where the relaying ends, which hangs up a terminal its
            // command has not closed.
            terminal::relay_remote(&mut self, &pty, signals)?;
        }
        self.wait_until(signals, |_| false);
        self.ended()
    }

    /// How the conversation ended.
    fn ended(self) -> Result<Answer, Failure> {
        self.outcome.unwrap_or_else(|| {
            Err(lost(Fault::plain(
                "fcage",
                "the wait for the session's answer ended without one".to_string(),
            )))
        })
    }

    /// Reads the session's messages and forwards the client's signals until
    /// the conversation has ended, or `sooner` holds of it.
    fn wait_until(&mut self, signals: &Signals, sooner: impl Fn(&Conversation<'_>) -> bool) {
        while self.outcome.is_none() && !sooner(self) {
            let mut fds = [
                PollFd::new(signals, PollFlags::IN),
                PollFd::new(self.stream, PollFlags::IN),
            ];
            match rustix::event::poll(&mut fds, None) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => {
                    self.outcome = Some(Err(lost(Fault::doing(
                        "fcage",
                        "waiting on the session",
                        &io::Error::from(errno),
                    ))));
                    return;
                }
            }
            let [signalled, sent] = fds.map(|fd| !fd.revents().is_empty());
            if signalled {
                self.forward_pending(signals);
            }
            if sent {
                let _ = self.read();
            }
        }
    }

    /// Reads every message the session has sent, saying each event, and
    /// breaks once the conversation has ended, however long ago.
    fn read(&mut self) -> ControlFlow<()> {
        while self.outcome.is_none() {
            let ended = match self.reader.next(self.stream) {
                Ok(Framed::Message(message, fds)) => match self.take(&message, fds) {
                    Ok(None) => continue,
                    Ok(Some(answer)) => Ok(answer),
                    Err(failure) => Err(failure),
                },
                Ok(Framed::Pending) => return ControlFlow::Continue(()),
                Ok(Framed::Closed) => Err(lost(Fault::plain(
                    "fcage",
                    "the session closed the connection before the command ended".to_string(),
                ))),
                Ok(Framed::Refused(why)) => Err(lost(Fault::plain(
                    "fcage",
                    format!("reading the session's answer: {why}"),
                ))),
                Err(error) => Err(lost(Fault::doing(
                    "fcage",
                    "reading the session's answer",
                    &error,
                ))),
            };
            self.outcome = Some(ended);
        }
        ControlFlow::Break(())
    }

    /// Passes each pending signal of [`FORWARDED`] on to the command, and drops
    /// the others.
    fn forward_pending(&mut self, signals: &Signals) {
        loop {
            match signals.read() {
                Ok(Some(signal)) => {
                    if FORWARDED
                        .iter()
                        .any(|forwarded| forwarded.as_raw() == signal)
                    {
                        self.interrupt(signal);
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    self.outcome = Some(Err(Failure::from(error)));
                    return;
                }
            }
        }
    }

    /// Forwards `signal` to the command, as a `signal` request.
    fn forward(&mut self, signal: i32) {
        let params = json!({"exec": EXEC_ID, "signal": signal});
        let line =
            session::line(&json!({"id": self.next_id, "method": "signal", "params": params}));
        self.next_id += 1;
        // A session that has gone is read as the connection's end, which is
        // what the client reports.
        let _ = session::send_message(self.stream, &line, &[]);
    }

    /// Takes one message of the session's: says it where it is an event,
    /// keeps the terminal a terminal exec's `started` hands over, and answers
    /// the exec's answer where it is that.
    fn take(&mut self, message: &[u8], mut fds: Vec<OwnedFd>) -> Result<Option<Answer>, Failure> {
        let unexpected =
            |what: &str| lost(Fault::plain("fcage", format!("the session sent {what}")));
        let Ok(Value::Object(mut message)) = serde_json::from_slice::<Value>(message) else {
            return Err(unexpected("a message that is not a JSON object"));
        };
        let hands_over =
            self.awaits_terminal && message.get("event").and_then(Value::as_str) == Some("started");
        match (hands_over, fds.len()) {
            (false, 0) => {}
            (true, 1) => {
                self.terminal = fds.pop();
                self.awaits_terminal = false;
            }
            (true, _) => {
                return Err(unexpected(
                    "the command's start without the one terminal it runs on",
                ));
            }
            (false, _) => {
                return Err(unexpected(
                    "descriptors, which only the start of an exec on a terminal carries",
                ));
            }
        }
        if message.contains_key("event") {
            // The exec's own events are the client's run's, so the member
            // naming the exec, which is the connection's, does not go with
            // them.
            message.remove("exec");
            output::say_received(&message).map_err(|_| Failure::ReaderGone)?;
            return Ok(None);
        }
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        match (message.remove("result"), message.remove("error")) {
            (Some(Value::Object(result)), None) if id == EXEC_ID => Ok(Some(Answer::Ended(result))),
            (None, Some(Value::Object(error))) if id == EXEC_ID => Ok(Some(Answer::Refused(error))),
            // A signal's answer. A signal that crossed the command's end names
            // no exec of the connection's any more, and the end's answer
            // follows.
            (_, Some(Value::Object(error))) if id.is_u64() => {
                if error.get("code").and_then(Value::as_str) != Some("no-such-exec") {
                    output::report(format_args!(
                        "fcage: the session did not forward a signal: {}",
                        text_of(&error)
                    ));
                }
                Ok(None)
            }
            (Some(_), None) if id.is_u64() => Ok(None),
            // An error answering no request: the session refused the
            // connection, or what the client sent.
            (None, Some(Value::Object(error))) => {
                Err(lost(Fault::plain("fcage", text_of(&error).to_string())))
            }
            _ => Err(unexpected(
                "a message that is neither an event nor an answer",
            )),
        }
    }
}

impl AsFd for Conversation<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

/// The session, as the relay of a terminal exec's terminal asks after the
/// command it holds: its messages are read as they come, the exec's answer
/// ends the relaying, as the client's own failure does, and a signal from
/// outside is passed on.
impl Remote for Conversation<'_> {
    fn ready(&mut self) -> ControlFlow<()> {
        self.read()
    }

    /// Forwards `signal`, or, for a command on a terminal that one has been
    /// forwarded to already, kills it: a signal there comes from outside alone,
    /// and a launch's relay takes a second for a request that went unheeded.
    /// Without a terminal each is forwarded, a `^C` among them.
    fn interrupt(&mut self, signal: i32) {
        let unheeded = std::mem::replace(&mut self.interrupted, self.on_a_terminal);
        self.forward(if unheeded {
            Signal::KILL.as_raw()
        } else {
            signal
        });
    }
}

/// Says how the exec ended, and answers what the client exits with.
fn conclude(answer: Result<Answer, Failure>) -> ExitCode {
    match answer {
        Ok(Answer::Ended(mut exited)) => {
            let code = shell_code(&exited).unwrap_or(FAILED);
            exited.insert("event".to_string(), json!("exited"));
            let _ = output::say_received(&exited);
            ExitCode::from(code)
        }
        Ok(Answer::Refused(error)) => {
            // A failure the session names is said as a launch says one: what
            // failed, its step and its errno where it has them, and the exit
            // status a launch failing so would have.
            let code = shell_code(&error).unwrap_or(FAILED);
            let mut failed = Map::new();
            failed.insert("event".to_string(), json!("failed"));
            failed.insert(
                "error".to_string(),
                error.get("code").cloned().unwrap_or(json!("fcage")),
            );
            for member in ["step", "errno"] {
                if let Some(value) = error.get(member) {
                    failed.insert(member.to_string(), value.clone());
                }
            }
            failed.insert("shell-code".to_string(), json!(code));
            failed.insert(
                "text".to_string(),
                json!(format!("fcage: {}", text_of(&error))),
            );
            let _ = output::say_received(&failed);
            ExitCode::from(code)
        }
        Err(failure) => failure.report(),
    }
}

/// The exit status a session's answer names, where it names one a process can
/// exit with.
fn shell_code(answer: &Map<String, Value>) -> Option<u8> {
    answer
        .get("shell-code")
        .and_then(Value::as_u64)
        .and_then(|code| u8::try_from(code).ok())
}

/// What an error the session sent says.
fn text_of(error: &Map<String, Value>) -> &str {
    error
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("the session gave no reason")
}

/// The client's own failure, which exits [`FAILED`].
fn lost(fault: Fault) -> Failure {
    Failure::Fcage(Diagnostic(fault))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::fixture::descriptor;

    /// `value` as the session writes a message, without its newline.
    fn message(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("JSON")
    }

    /// What a message the client refuses is refused for.
    fn refusal(taken: Result<Option<Answer>, Failure>) -> String {
        match taken {
            Err(Failure::Fcage(Diagnostic(fault))) => fault.message,
            Ok(_) => panic!("the message was taken"),
            Err(_) => panic!("the message failed another way"),
        }
    }

    #[test]
    fn a_refused_exec_exits_as_the_refusal_says_and_125_where_it_does_not() {
        let refused = |error: Value| match error {
            Value::Object(error) => conclude(Ok(Answer::Refused(error))),
            other => panic!("{other} is no error"),
        };
        let absent = json!({"code": "setup", "text": "no such command", "shell-code": 127});
        assert_eq!(refused(absent), ExitCode::from(127));
        let ending = json!({"code": "ending", "text": "the session is ending"});
        assert_eq!(refused(ending), ExitCode::from(FAILED));
    }

    #[test]
    fn a_terminal_arrives_with_the_start_of_an_exec_that_asked_for_one_and_nowhere_else() {
        let (stream, _session) = UnixStream::pair().expect("a socket pair");
        let started = message(&json!({"event": "started", "exec": 1, "pid": 7}));
        let other = message(&json!({"event": "dropped", "exec": 1, "count": 2}));
        let answer = message(&json!({"id": 1, "result": {"code": 0}}));

        // Asked for: the start hands it over, once.
        let mut conversation = Conversation::new(&stream, true);
        assert!(matches!(conversation.take(&other, Vec::new()), Ok(None)));
        assert!(conversation.terminal.is_none() && conversation.awaits_terminal);
        assert!(refusal(conversation.take(&other, vec![descriptor()])).contains("descriptors"));
        assert!(matches!(
            conversation.take(&started, vec![descriptor()]),
            Ok(None)
        ));
        assert!(conversation.terminal.is_some() && !conversation.awaits_terminal);
        assert!(refusal(conversation.take(&started, vec![descriptor()])).contains("descriptors"));

        // Asked for, and the start carries none, or more than the one.
        for fds in [Vec::new(), vec![descriptor(), descriptor()]] {
            let mut conversation = Conversation::new(&stream, true);
            assert!(refusal(conversation.take(&started, fds)).contains("without the one terminal"));
        }

        // Not asked for: nothing carries a descriptor, the answer included.
        let mut conversation = Conversation::new(&stream, false);
        assert!(refusal(conversation.take(&started, vec![descriptor()])).contains("descriptors"));
        assert!(matches!(conversation.take(&started, Vec::new()), Ok(None)));
        assert!(conversation.terminal.is_none());
        assert!(refusal(conversation.take(&answer, vec![descriptor()])).contains("descriptors"));
        assert!(matches!(
            conversation.take(&answer, Vec::new()),
            Ok(Some(Answer::Ended(_)))
        ));
    }
}
