//! A session's requests: the shape of each method's, and what the server
//! answers with.
//!
//! A request is one JSON object with an `id` and a `method`, and its params,
//! read strictly: an unknown member is refused. An `exec`'s params name the
//! command and the streams it passes, each of the kinds a launch hands over,
//! or the terminal it runs on in their place; a `signal`'s name the exec and
//! the signal. A response carries the request's `id`, as each of its exec's
//! events does.
//!
//! The socket `--netstack-ask` serves on speaks the same messages, and asks its
//! clients something too, so a client there sends a [`Response`] as well: a
//! [`Message`] is either.

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::Duration;

use ferroday_cage::{Exec, Stdio, Terminal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::events::{self, Bytes, Event, Fault};
use crate::line::json_line;
use crate::streams;

/// The longest id a request may carry, in bytes of its string.
///
/// The id comes back on the request's response and on every event of its
/// exec's, and a connection holds it for as long as either may be written, so
/// a long one would multiply what the connection holds.
const MAX_ID: usize = 256;

/// Written out as 256 in the session module's documentation.
const _: () = assert!(MAX_ID == 256);

/// The longest text a refusal carries, in bytes: enough for a message naming a
/// path as long as the kernel takes one. A refusal quotes the request it
/// refuses, which can be as long as the server reads.
const MAX_TEXT: usize = 8 << 10;

/// The members of a message, the line `message` read as a JSON object, or why
/// not. The refusal is sent under a null id, since none could be read.
fn members(message: &[u8]) -> Result<serde_json::Map<String, Value>, (Value, Refusal)> {
    let value: Value = serde_json::from_slice(message).map_err(|error| {
        (
            Value::Null,
            Refusal::new("parse", format!("the message is not JSON: {error}")),
        )
    })?;
    match value {
        Value::Object(members) => Ok(members),
        _ => Err((
            Value::Null,
            Refusal::new("invalid-request", "a request is a JSON object".to_string()),
        )),
    }
}

/// Takes the id out of a message's `members`: a number, or a string no longer
/// than [`MAX_ID`].
fn take_id(members: &mut serde_json::Map<String, Value>) -> Result<Value, (Value, Refusal)> {
    let refused = |text: String| (Value::Null, Refusal::new("invalid-request", text));
    match members.remove("id") {
        Some(Value::String(id)) if id.len() > MAX_ID => Err(refused(format!(
            "a request's id is at most {MAX_ID} bytes long"
        ))),
        Some(id @ (Value::Number(_) | Value::String(_))) => Ok(id),
        _ => Err(refused(
            "a request has an id, a number or a string".to_string(),
        )),
    }
}

/// What a client sends a server that asks its clients something as well as
/// serving their requests.
pub(crate) enum Message {
    /// A request of the client's.
    Request(Request),
    /// Its response to a request of the server's.
    Response(Response),
}

impl Message {
    /// Reads `message` as a response, where it names no method and has a
    /// `result` or an `error`, and as a request otherwise. A refusal comes with
    /// the id it is sent under, as [`Request::parse`]'s does.
    pub(crate) fn parse(message: &[u8]) -> Result<Message, (Value, Refusal)> {
        let members = members(message)?;
        let responds = members.contains_key("result") || members.contains_key("error");
        match responds && !members.contains_key("method") {
            true => Response::of(members).map(Message::Response),
            false => Request::of(members).map(Message::Request),
        }
    }
}

/// A client's response to a request of the server's.
pub(crate) struct Response {
    /// The id of the request it responds to.
    pub(crate) id: Value,
    /// Its result, or `None` where it carries an error instead.
    result: Option<Value>,
}

impl Response {
    /// The response `members` hold, read strictly: an id, and either a result
    /// or an error.
    fn of(mut members: serde_json::Map<String, Value>) -> Result<Response, (Value, Refusal)> {
        let id = take_id(&mut members)?;
        let result = members.remove("result");
        // An error stands in a result's place, never beside one.
        if result.is_none() {
            members.remove("error");
        }
        if let Some(member) = members.keys().next() {
            let text = format!(
                "a response has no member {member:?}; its members are id, and result or error"
            );
            return Err((id, Refusal::new("invalid-request", text)));
        }
        Ok(Response { id, result })
    }

    /// The result, read as `T`. `expected` says what one is, for the refusal of
    /// another and of an error.
    pub(crate) fn result_as<T: for<'de> Deserialize<'de>>(
        &self,
        expected: &str,
    ) -> Result<T, Refusal> {
        let refused = |why: String| {
            Refusal::new("invalid-result", format!("{why}; the result is {expected}"))
        };
        match &self.result {
            Some(result) => {
                T::deserialize(result).map_err(|error| refused(format!("the result: {error}")))
            }
            None => Err(refused("an error answers nothing".to_string())),
        }
    }
}

/// A request, its shape checked.
pub(crate) struct Request {
    /// Its id, a number or a string no longer than [`MAX_ID`], which its
    /// response and its exec's events carry back.
    pub(crate) id: Value,
    /// The method it names.
    pub(crate) method: String,
    /// Its parameters, where it has any.
    params: Option<serde_json::Map<String, Value>>,
}

impl Request {
    /// Reads `message` as a request, or answers why not, with the id the
    /// response carries: the request's own where it could be read.
    pub(super) fn parse(message: &[u8]) -> Result<Request, (Value, Refusal)> {
        Request::of(members(message)?)
    }

    /// The request `members` hold, read strictly.
    fn of(mut object: serde_json::Map<String, Value>) -> Result<Request, (Value, Refusal)> {
        let id = take_id(&mut object)?;
        let invalid = |text: String| (id.clone(), Refusal::new("invalid-request", text));
        let method = match object.remove("method") {
            Some(Value::String(method)) => method,
            _ => {
                return Err(invalid(
                    "a request names its method as a string".to_string(),
                ));
            }
        };
        let params = match object.remove("params") {
            None => None,
            Some(Value::Object(params)) => Some(params),
            Some(_) => {
                return Err((
                    id,
                    Refusal::new(
                        "invalid-params",
                        "a request's params are an object".to_string(),
                    ),
                ));
            }
        };
        if let Some(member) = object.keys().next() {
            return Err(invalid(format!(
                "a request has no member {member:?}; its members are id, method and params"
            )));
        }
        Ok(Request { id, method, params })
    }

    /// Refuses parameters for a method that takes none.
    pub(crate) fn no_params(&self) -> Result<(), Refusal> {
        match &self.params {
            Some(params) if !params.is_empty() => Err(Refusal::new(
                "invalid-params",
                format!("{} takes no params", self.method),
            )),
            _ => Ok(()),
        }
    }

    /// The response to a `hello`, which takes no parameters: the protocol's
    /// version, and the release that speaks it.
    pub(crate) fn hello(&self) -> Result<Vec<u8>, Refusal> {
        self.no_params()?;
        Ok(result(&self.id, events::release()))
    }

    /// The refusal of a method the server does not have, whose own `methods`
    /// names.
    pub(crate) fn unknown_method(&self, methods: &str) -> Refusal {
        Refusal::new(
            "method-not-found",
            format!(
                "no method is named {:?}; the methods are {methods}",
                self.method
            ),
        )
    }

    /// The parameters, read as `T`.
    pub(super) fn params_as<T: for<'de> Deserialize<'de>>(&self) -> Result<T, Refusal> {
        let none = serde_json::Map::new();
        T::deserialize(self.params.as_ref().unwrap_or(&none)).map_err(|error| {
            Refusal::new(
                "invalid-params",
                format!("{}'s params: {error}", self.method),
            )
        })
    }
}

/// An `exec` request's parameters: what the server reads, and what
/// `fcage --exec` writes, so the two ends share one schema.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ExecParams {
    /// The command: an absolute path, or with path lookup a bare name.
    pub command: Bytes,
    /// Its arguments, after the command.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<Bytes>,
    /// Variables set over the launch's environment, in order, as pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<(Bytes, Bytes)>,
    /// The working directory, where not the launch's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<Bytes>,
    /// Whether a bare command name is looked up on `PATH`, where not as the
    /// launch says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_lookup: Option<bool>,
    /// Standard input.
    #[serde(default)]
    pub stdin: Disposition,
    /// Standard output.
    #[serde(default)]
    pub stdout: Disposition,
    /// Standard error.
    #[serde(default)]
    pub stderr: Disposition,
    /// The pseudoterminal the command runs on, which is then all three of its
    /// streams, so the request passes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalParams>,
    /// Seconds until the command is asked to end, as `--timeout` counts them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<f64>,
    /// Seconds from that until it is killed, as `--kill-after` counts them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_after: Option<f64>,
}

/// An `exec` request's `terminal`: the window size the command's
/// pseudoterminal starts with. A dimension left out, or zero, which is what a
/// terminal of unknown size reports, is the library's default for it, 24 rows
/// and 80 columns.
#[derive(Serialize, Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TerminalParams {
    /// The window's height in character cells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// The window's width in character cells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
}

/// What an `exec` request asks for, its parameters read.
pub(super) struct Asked {
    /// The further command.
    pub(super) exec: Exec,
    /// The pseudoterminal it runs on, where it asks for one.
    pub(super) terminal: Option<Terminal>,
    /// How long until it is asked to end, where it is bounded.
    pub(super) timeout: Option<Duration>,
    /// The grace between its termination and its kill.
    pub(super) kill_after: Duration,
}

/// A `signal` request's parameters.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct SignalParams {
    /// The id of the request that started the exec.
    pub(super) exec: Value,
    /// The signal, by its number, as an `exited` event writes one.
    pub(super) signal: i32,
}

/// Where one of an exec's standard streams goes.
#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Disposition {
    /// Nowhere: `/dev/null`.
    #[default]
    Null,
    /// A descriptor the request passes, in stream order.
    Passed,
}

impl ExecParams {
    /// The exec the parameters describe, its streams the descriptors `fds`
    /// passed in stream order, or its terminal, with its timeout and the grace
    /// before its kill. `path_lookup` and `kill_after` are what the session
    /// gives an exec that does not say.
    pub(super) fn into_exec(
        self,
        fds: Vec<OwnedFd>,
        path_lookup: bool,
        kill_after: Duration,
    ) -> Result<Asked, Refusal> {
        let dispositions = [self.stdin, self.stdout, self.stderr];
        let passed = dispositions
            .iter()
            .filter(|&&disposition| disposition == Disposition::Passed)
            .count();
        // A terminal is all three of the command's streams, so one passed
        // beside it asks for two different things. The library refuses the
        // combination too, as a configuration error of the exec's; this names
        // the request's own members.
        if self.terminal.is_some() && (passed != 0 || !fds.is_empty()) {
            return Err(Refusal::new(
                "invalid-params",
                "an exec on a terminal has the terminal as its three streams, and passes none"
                    .to_string(),
            ));
        }
        if passed != fds.len() {
            return Err(Refusal::new(
                "invalid-params",
                format!(
                    "the request passes {} descriptors and names {passed} streams \"passed\"",
                    fds.len()
                ),
            ));
        }
        let mut fds = fds.into_iter();
        let mut streams: [Stdio; 3] = [Stdio::Null, Stdio::Null, Stdio::Null];
        for ((stream, disposition), name) in
            streams.iter_mut().zip(dispositions).zip(streams::NAMES)
        {
            if disposition == Disposition::Passed {
                let fd = fds.next().expect("counted above");
                judge_passed(&fd, name)?;
                *stream = Stdio::from_fd(fd);
            }
        }
        let seconds = |name: &str, seconds: Option<f64>| {
            seconds
                .map(|seconds| crate::args::duration_of_seconds(name, seconds))
                .transpose()
                .map_err(|message| Refusal::new("invalid-params", message))
        };
        let timeout = seconds("timeout", self.timeout)?;
        let kill_after = seconds("kill-after", self.kill_after)?.unwrap_or(kill_after);
        let os = |bytes: &Bytes| OsStr::from_bytes(&bytes.0).to_os_string();
        let mut exec = Exec::new(PathBuf::from(os(&self.command)))
            .args(self.args.iter().map(os))
            .envs(self.env.iter().map(|(name, value)| (os(name), os(value))))
            .path_lookup(self.path_lookup.unwrap_or(path_lookup))
            // The server is the exec's caller: a server that goes takes its
            // execs with it.
            .stop_with_caller(true);
        // An exec on a terminal names no stream of its own.
        if self.terminal.is_none() {
            let [stdin, stdout, stderr] = streams;
            exec = exec.stdin(stdin).stdout(stdout).stderr(stderr);
        }
        if let Some(cwd) = &self.cwd {
            exec = exec.current_dir(PathBuf::from(os(cwd)));
        }
        let terminal = self
            .terminal
            .map(|size| Terminal::new().size(size.rows.unwrap_or(0), size.cols.unwrap_or(0)));
        Ok(Asked {
            exec,
            terminal,
            timeout,
            kill_after,
        })
    }
}

/// Refuses a passed descriptor the command could not be handed as it is; see
/// the module documentation, and [`streams`], whose judgement this is.
fn judge_passed(fd: &OwnedFd, stream: &'static str) -> Result<(), Refusal> {
    let refused = |what: &str| {
        Refusal::new(
            "stream-refused",
            format!(
                "the {stream} passed is {what}; an exec is given a pipe, a socket or a \
                 character device"
            ),
        )
        .with("stream", json!(stream))
    };
    match streams::handling(fd.as_fd()) {
        Ok(streams::Handling::HandOver) => Ok(()),
        Ok(streams::Handling::Relay(_)) => Err(refused(
            "a file, which the command could reopen through /proc/self/fd with more access than \
             the descriptor carries; relay it through a pipe",
        )),
        Ok(streams::Handling::Refuse(what)) => Err(refused(what)),
        Err(error) => Err(refused(&format!(
            "a descriptor that cannot be examined ({})",
            ferroday_cage::ErrorChain::new(&error)
        ))),
    }
}

/// Why a request is refused: the error a response carries.
pub(crate) struct Refusal {
    /// The error's members: `code`, `text`, and those the code names.
    members: serde_json::Map<String, Value>,
}

impl Refusal {
    /// A refusal with `code`, saying `text`, cut short past [`MAX_TEXT`].
    pub(crate) fn new(code: &str, mut text: String) -> Refusal {
        if text.len() > MAX_TEXT {
            text.truncate(text.floor_char_boundary(MAX_TEXT));
            text.push_str("...");
        }
        let mut members = serde_json::Map::new();
        members.insert("code".to_string(), json!(code));
        members.insert("text".to_string(), json!(text));
        Refusal { members }
    }

    /// A refusal naming `fault` as the event stream names a failure: its kind
    /// as the code, and its step, its errno and what the command used where it
    /// has them.
    pub(super) fn of_fault(fault: Fault) -> Refusal {
        let mut refusal = Refusal::new(fault.error, fault.message);
        if let Some(step) = fault.step {
            refusal = refusal.with("step", json!(step));
        }
        if let Some(errno) = fault.errno {
            refusal = refusal.with("errno", json!(errno));
        }
        if let Some(usage) = fault.usage {
            refusal = refusal.with("usage", json!(usage));
        }
        refusal
    }

    /// The refusal with the member `name` added.
    pub(super) fn with(mut self, name: &str, value: Value) -> Refusal {
        self.members.insert(name.to_string(), value);
        self
    }

    /// The response refusing the request `id` names.
    pub(crate) fn response(self, id: &Value) -> Vec<u8> {
        /// The response, as it is written.
        #[derive(Serialize)]
        struct Refused<'a> {
            id: &'a Value,
            error: &'a serde_json::Map<String, Value>,
        }

        line(&Refused {
            id,
            error: &self.members,
        })
    }
}

/// What a server sends a client, as each of its clients reads it.
///
/// A client passes over what it does not know, so a server can add to what it
/// says: a member, a kind of event, a method. The first of `event`, `method`,
/// `error` and `result` that a message has says what it is.
pub(crate) enum Sent {
    /// An event, with all its members.
    Event(serde_json::Map<String, Value>),
    /// A request of the server's, with all its members.
    Request(serde_json::Map<String, Value>),
    /// The refusal of the request `id` names, or, under a null id, of the client
    /// or of something it sent.
    Error { id: Value, error: Value },
    /// The answer to the request `id` names.
    Result { id: Value, result: Value },
    /// None of these.
    Other,
}

impl Sent {
    /// Reads `message`, which fails only where it is not JSON.
    pub(crate) fn of(message: &[u8]) -> serde_json::Result<Sent> {
        let Value::Object(mut members) = serde_json::from_slice(message)? else {
            return Ok(Sent::Other);
        };
        if members.contains_key("event") {
            return Ok(Sent::Event(members));
        }
        if members.contains_key("method") {
            return Ok(Sent::Request(members));
        }
        let id = members.remove("id").unwrap_or_default();
        Ok(match (members.remove("error"), members.remove("result")) {
            (Some(error), _) => Sent::Error { id, error },
            (None, Some(result)) => Sent::Result { id, result },
            (None, None) => Sent::Other,
        })
    }
}

/// The request for `method` under `id`, as either end writes one.
pub(crate) fn request(id: impl Serialize, method: &str, params: Option<impl Serialize>) -> Vec<u8> {
    /// The request, as it is written.
    #[derive(Serialize)]
    struct Asked<'a, I, P> {
        id: I,
        method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        params: Option<P>,
    }

    line(&Asked { id, method, params })
}

/// The response answering the request `id` names with `result`, as either end
/// writes one.
pub(crate) fn result(id: impl Serialize, result: impl Serialize) -> Vec<u8> {
    /// The response, as it is written.
    #[derive(Serialize)]
    struct Answered<I, R> {
        id: I,
        result: R,
    }

    line(&Answered { id, result })
}

/// `event` as a line of the connection, naming the exec `id` started.
pub(super) fn exec_event(event: &Event, id: &Value) -> Vec<u8> {
    /// The event, as it is written.
    #[derive(Serialize)]
    struct OfAnExec<'a> {
        #[serde(flatten)]
        event: &'a Event,
        exec: &'a Value,
    }

    line(&OfAnExec { event, exec: id })
}

/// `value` as one line of a connection.
fn line(value: &impl Serialize) -> Vec<u8> {
    // What the protocol writes has string keys alone, and so always writes.
    json_line(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::fixture::descriptor;

    #[test]
    fn a_refusal_carries_what_the_command_used_where_the_failure_has_it() {
        let lost = || Fault::plain("supervisor-lost", "the outcome is lost".to_string());
        let plain = Refusal::of_fault(lost());
        assert!(!plain.members.contains_key("usage"), "{:?}", plain.members);
        let refusal = Refusal::of_fault(Fault {
            usage: Some(Box::new(events::fixture::oom_killed(2))),
            ..lost()
        });
        assert_eq!(refusal.members["usage"], json!({"cgroup-oom-kills": 2}));
    }

    #[test]
    fn a_message_is_a_response_where_it_names_no_method_and_has_an_outcome() {
        let read = |message: &str| match Message::parse(message.as_bytes()) {
            Ok(Message::Request(request)) => Ok(("request", request.id)),
            Ok(Message::Response(response)) => {
                let read = response.result_as::<bool>("true or false");
                let kind = match read {
                    Ok(true) => "true",
                    Ok(false) => "false",
                    Err(refusal) => {
                        assert_eq!(refusal.members["code"], "invalid-result");
                        "no answer"
                    }
                };
                Ok((kind, response.id))
            }
            Err((id, refusal)) => Err((id, refusal.members["code"].clone())),
        };
        let invalid = |id: Value| Err((id, json!("invalid-request")));
        assert_eq!(
            read(r#"{"id": "a", "method": "watch"}"#),
            Ok(("request", json!("a")))
        );
        assert_eq!(read(r#"{"id": 1, "result": true}"#), Ok(("true", json!(1))));
        assert_eq!(
            read(r#"{"id": 1, "result": false}"#),
            Ok(("false", json!(1)))
        );
        assert_eq!(
            read(r#"{"id": 1, "result": {}}"#),
            Ok(("no answer", json!(1)))
        );
        assert_eq!(
            read(r#"{"id": 1, "error": {"code": "x"}}"#),
            Ok(("no answer", json!(1)))
        );
        // Neither one nor the other, both at once, and more than either.
        assert_eq!(read(r#"{"id": 1}"#), invalid(json!(1)));
        assert_eq!(
            read(r#"{"id": 1, "method": "watch", "result": true}"#),
            invalid(json!(1))
        );
        assert_eq!(
            read(r#"{"id": 1, "result": true, "error": {}}"#),
            invalid(json!(1))
        );
        assert_eq!(
            read(r#"{"id": 1, "result": true, "rule": "*"}"#),
            invalid(json!(1))
        );
        assert_eq!(read(r#"{"result": true}"#), invalid(Value::Null));
        assert_eq!(read("[]"), invalid(Value::Null));
    }

    #[test]
    fn what_a_server_sends_is_told_by_the_first_member_that_says() {
        let kind = |message: &str| match Sent::of(message.as_bytes()) {
            Ok(Sent::Event(members)) => format!("event of {}", members.len()),
            Ok(Sent::Request(members)) => format!("request of {}", members.len()),
            Ok(Sent::Error { id, error }) => format!("error {id} {error}"),
            Ok(Sent::Result { id, result }) => format!("result {id} {result}"),
            Ok(Sent::Other) => "other".to_string(),
            Err(_) => "not JSON".to_string(),
        };
        for (message, expected) in [
            (
                r#"{"event": "e", "method": "m", "error": 1, "result": 2}"#,
                "event of 4",
            ),
            (r#"{"id": 1, "method": "m", "error": 1}"#, "request of 3"),
            (r#"{"id": 1, "error": {}, "result": 2}"#, "error 1 {}"),
            (r#"{"error": {}}"#, "error null {}"),
            (r#"{"id": 1, "result": {}, "more": 3}"#, "result 1 {}"),
            (r#"{"id": 1}"#, "other"),
            ("[]", "other"),
            ("{", "not JSON"),
        ] {
            assert_eq!(kind(message), expected, "{message}");
        }
    }

    #[test]
    fn a_request_is_read_strictly() {
        let id = |message: &str| match Request::parse(message.as_bytes()) {
            Ok(request) => Ok(request.id),
            Err((id, refusal)) => Err((id, refusal.members["code"].clone())),
        };
        assert_eq!(id(r#"{"id": "a", "method": "hello"}"#), Ok(json!("a")));
        assert_eq!(
            id(r#"{"id": 7, "method": "hello", "params": {}}"#),
            Ok(json!(7))
        );
        for (message, answered_id, code) in [
            ("[]", Value::Null, "invalid-request"),
            (r#"{"method": "hello"}"#, Value::Null, "invalid-request"),
            (
                r#"{"id": null, "method": "hello"}"#,
                Value::Null,
                "invalid-request",
            ),
            (r#"{"id": 1.5e400}"#, Value::Null, "parse"),
            (r#"{"id": 3}"#, json!(3), "invalid-request"),
            (r#"{"id": 3, "method": 4}"#, json!(3), "invalid-request"),
            (
                r#"{"id": 3, "method": "hello", "params": []}"#,
                json!(3),
                "invalid-params",
            ),
            (
                r#"{"id": 3, "method": "hello", "jsonrpc": "2.0"}"#,
                json!(3),
                "invalid-request",
            ),
        ] {
            assert_eq!(id(message), Err((answered_id, json!(code))), "{message}");
        }
    }

    #[test]
    fn a_requests_id_is_held_to_its_bound() {
        let parsed = |id: &str| {
            let message = json!({"id": id, "method": "hello"}).to_string();
            Request::parse(message.as_bytes())
                .map(|request| request.id)
                .map_err(|(id, refusal)| (id, refusal.members["code"].clone()))
        };
        let longest = "i".repeat(MAX_ID);
        assert_eq!(parsed(&longest), Ok(json!(longest)));
        // The answer does not carry it back.
        assert_eq!(
            parsed(&"i".repeat(MAX_ID + 1)),
            Err((Value::Null, json!("invalid-request")))
        );
    }

    #[test]
    fn a_refusal_quotes_no_more_than_its_bound_of_what_it_refuses() {
        // A message that is mostly a member's name, which the refusal quotes,
        // cut inside a character of it.
        let member = "\u{e9}".repeat(1 << 20);
        let message = json!({"id": 1, "method": "hello", member: 1}).to_string();
        let Err((id, refusal)) = Request::parse(message.as_bytes()) else {
            panic!("the request has no such member");
        };
        assert_eq!(id, json!(1));
        let response = refusal.response(&id);
        assert!(response.len() < 2 * MAX_TEXT, "{} bytes", response.len());
        let response: Value = serde_json::from_slice(&response).expect("the response is JSON");
        let text = response["error"]["text"].as_str().expect("a text");
        assert!(
            text.starts_with("a request has no member \"\u{e9}"),
            "{text}"
        );
        assert!(text.ends_with("\u{e9}..."), "{text}");
    }

    #[test]
    fn an_execs_event_carries_the_events_members_and_its_exec() {
        for event in [Event::started(7), Event::warning("fcage: a line")] {
            let mut expected: Value =
                serde_json::from_slice(&event.line()).expect("the event is JSON");
            expected["exec"] = json!("a");
            let line = exec_event(&event, &json!("a"));
            assert_eq!(line.last(), Some(&b'\n'));
            let read: Value = serde_json::from_slice(&line).expect("the line is JSON");
            assert_eq!(read, expected);
        }
    }

    #[test]
    fn a_signal_names_its_exec_and_the_signals_number() {
        let read = |value: Value| serde_json::from_value::<SignalParams>(value).is_ok();
        assert!(read(json!({"exec": 1, "signal": 2})));
        assert!(read(json!({"exec": "a", "signal": 15})));
        for refused in [
            json!({"signal": 2}),
            json!({"exec": 1}),
            json!({"exec": 1, "signal": "INT"}),
            json!({"exec": 1, "signal": 2.5}),
            json!({"exec": 1, "signal": 2, "group": true}),
        ] {
            assert!(!read(refused.clone()), "{refused}");
        }
    }

    #[test]
    fn an_exec_names_as_many_passed_streams_as_it_passes() {
        let params = |value: Value| -> ExecParams {
            serde_json::from_value(value).expect("the params read")
        };
        let refused = |value: Value, fds: Vec<OwnedFd>| {
            params(value)
                .into_exec(fds, false, Duration::from_secs(10))
                .err()
                .map(|refusal| refusal.members["code"].clone())
        };
        // A terminal is the exec's three streams, so none is passed beside
        // it, by name or as a descriptor.
        assert_eq!(
            refused(
                json!({"command": "/bin/sh", "terminal": {}, "stdout": "passed"}),
                vec![descriptor()]
            ),
            Some(json!("invalid-params"))
        );
        assert_eq!(
            refused(
                json!({"command": "/bin/sh", "terminal": {}}),
                vec![descriptor()]
            ),
            Some(json!("invalid-params"))
        );
        assert_eq!(
            refused(
                json!({"command": "/bin/true", "stdout": "passed"}),
                Vec::new()
            ),
            Some(json!("invalid-params"))
        );
        assert_eq!(
            refused(json!({"command": "/bin/true"}), vec![descriptor()]),
            Some(json!("invalid-params"))
        );
        assert_eq!(
            refused(
                json!({"command": "/bin/true", "stdin": "passed"}),
                vec![descriptor()]
            ),
            None
        );
        let asked = params(json!({
            "command": "/bin/true", "timeout": 1.5, "path-lookup": false,
        }))
        .into_exec(Vec::new(), true, Duration::from_secs(10))
        .ok()
        .expect("accepted");
        assert_eq!(asked.timeout, Some(Duration::from_millis(1500)));
        assert_eq!(
            asked.kill_after,
            Duration::from_secs(10),
            "the session's grace"
        );
        assert!(!asked.exec.get_path_lookup(), "the exec's own setting wins");
        assert!(
            asked.exec.get_stop_with_caller(),
            "an exec ends with its server"
        );
        assert!(asked.terminal.is_none(), "a terminal unasked for");
    }

    #[test]
    fn an_exec_on_a_terminal_states_its_size_or_takes_the_default() {
        let size = |terminal: Value| {
            let params: ExecParams =
                serde_json::from_value(json!({"command": "/bin/sh", "terminal": terminal})).ok()?;
            let asked = params
                .into_exec(Vec::new(), false, Duration::from_secs(10))
                .ok()?;
            asked.terminal.map(|terminal| terminal.get_size())
        };
        assert_eq!(size(json!({})), Some((24, 80)));
        assert_eq!(size(json!({"rows": 50, "cols": 132})), Some((50, 132)));
        // A dimension left out, and one a terminal of unknown size reports.
        assert_eq!(size(json!({"rows": 50})), Some((50, 80)));
        assert_eq!(size(json!({"rows": 0, "cols": 132})), Some((24, 132)));
        for refused in [
            json!(true),
            json!({"rows": -1}),
            json!({"rows": 70000}),
            json!({"rows": 24, "columns": 80}),
        ] {
            assert_eq!(size(refused.clone()), None, "{refused}");
        }
    }
}
