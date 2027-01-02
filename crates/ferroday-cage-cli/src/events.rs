//! The events `fcage` writes for a program to read.
//!
//! With `--events PATH`, every line `fcage` would write of its own on standard
//! error is written to PATH instead, as an event, and standard error carries
//! the command's output alone. Each event is one JSON object on a line of its
//! own, UTF-8, with no newline inside it.
//!
//! - **Each event names its kind** in its `event` member: `hello`, `started`,
//!   `published`, `network`, `seccomp`, `dropped`, `provision`, `warning`,
//!   `exited` or `failed`, for a session's server `serving` and `ended`, and
//!   for a run that asks before it refuses a destination `asking`, `asked`,
//!   `answered` and `granted`.
//! - **A stream begins with `hello`.** Its `protocol` is this vocabulary's
//!   version, [`PROTOCOL`], and its `fcage` is the release that wrote it.
//! - **A reader ignores the members and the kinds it does not know.** Within one
//!   protocol version, events gain members and kinds and lose none. A change
//!   that would break a reader is a kind or a member under a new name.
//! - **An event that has a line for a person carries it as `text`**, as
//!   standard error would have had it, a [`Line`]. A report the library adds
//!   that this vocabulary does not name yet is still an event: its `report` is
//!   `other`, and its `text` says what it is.
//! - **Bytes that are not UTF-8** are written as `{"base64": "..."}`, and any
//!   other byte string as a JSON string; see [`Bytes`]. A session's requests
//!   spell a byte string either way.
//! - **A launch's last event is `exited` or `failed`**, and a session's server's
//!   `ended` or `failed`. Its `shell-code` is `fcage`'s exit status. A `failed` follows an `exited` where the command
//!   ended and `fcage` failed after it, as a relay that lost output does. A run
//!   that only provisions ends with neither.
//!
//! The vocabulary is `fcage`'s, mapped here from the library's types rather
//! than serialized from them. The stream is part of `fcage`'s contract, which
//! versions apart from the library, so a name the library changes reaches the
//! stream only through a change here. Two rules name what the library
//! enumerates, and both are the library's variant names in kebab case: a
//! failure's `error` is the [`Error`] variant, written out below, and its
//! `step` is the [`SetupStep`] variant, read from its derived `Debug`, since
//! the library adds steps more often than any other kind of name.

use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::time::Duration;

use ferroday_cage::provision::Stream;
use ferroday_cage::{
    Error, ExitStatus, FlowAdmission, FlowRefusal, NetStackReport, NetStackRequest,
    RequestedDestination, ResourceUsage, SeccompReport, SetupStep, Transport,
};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap as _, Serializer};
use serde::{Deserialize, Serialize};

use crate::line::{Line, json_line};

/// The version of the vocabulary, which every stream's `hello` carries.
pub const PROTOCOL: u32 = 1;

/// What a socket's server answers `hello` with: the vocabulary's version, and
/// the release that speaks it.
pub fn release() -> Hello {
    Hello {
        protocol: PROTOCOL,
        fcage: env!("CARGO_PKG_VERSION"),
    }
}

/// Something `fcage` says of its own, as a program reads it.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// The stream's first event.
    Hello(Hello),
    /// The command was released.
    Started(Started),
    /// A port the network stack publishes was bound on the host.
    Published(Published),
    /// A report of the network stack's.
    Network(Box<Network>),
    /// A report of the seccomp filter's.
    Seccomp(Box<Seccomp>),
    /// Reports were dropped where nothing took them in time.
    Dropped(Dropped),
    /// A provisioning run's progress, or the output of a command it ran.
    Provision(Provision),
    /// A line of `fcage`'s own that is neither a report nor an outcome.
    Warning(Warning),
    /// The command ended, or its timeout expired.
    Exited(Exited),
    /// A failure that decides `fcage`'s exit status.
    Failed(Failed),
    /// A session's server listens on its socket.
    Serving(Serving),
    /// A session's server is done.
    Ended(SessionEnded),
    /// The socket that answers the network stack's requests listens.
    Asking(Asking),
    /// The network stack asks about a destination before it refuses it.
    Asked(Box<Asked>),
    /// A request of the network stack's was answered, or was not in time.
    Answered(Answered),
    /// What the run's answers allowed.
    Granted(Granted),
}

/// `hello`: the stream's first event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Hello {
    /// [`PROTOCOL`].
    protocol: u32,
    /// The `fcage` release writing the stream.
    fcage: &'static str,
}

/// `started`: the command was released.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Started {
    /// The host's process id of the process the launch's handle holds: the
    /// sandbox's init where it has a PID namespace, and otherwise the command.
    pid: u32,
}

/// `published`: a port the network stack publishes was bound on the host.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Published {
    /// The sandbox's port.
    guest_port: u16,
    /// The host's address and port it is reached at.
    address: String,
    /// The line standard error carries: only where the kernel chose the port,
    /// since the caller named any other.
    #[serde(skip)]
    line: Option<Line>,
}

/// `network`: a report of the network stack's.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Network {
    /// Which report: `flow-admitted`, `flow-refused`, `flow-cut`,
    /// `question-relayed`, `question-refused`, `question-withheld`,
    /// `server-asked`, or `other`.
    report: &'static str,
    /// `tcp` or `udp`, for a flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'static str>,
    /// The guest's address and port.
    #[serde(skip_serializing_if = "Option::is_none")]
    guest: Option<String>,
    /// The destination's address and port, for a flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    destination: Option<String>,
    /// The name a flow's destination was resolved from, or a question's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// A question's record type, as the number DNS gives it.
    #[serde(skip_serializing_if = "Option::is_none")]
    record_type: Option<u16>,
    /// Why the stack carried a flow or relayed a question.
    #[serde(skip_serializing_if = "Option::is_none")]
    admission: Option<&'static str>,
    /// Why the stack refused a flow or a question.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<&'static str>,
    /// The destination rule that decided, as a rule is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    /// The cloud whose instance services a refused address belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud: Option<&'static str>,
    /// The server a flow asks for, or one it was refused for.
    #[serde(skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
    /// Whether the server a flow asks for is at the flow's address.
    #[serde(skip_serializing_if = "Option::is_none")]
    server_resolved: Option<bool>,
    /// Why the server a flow asks for could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    /// The line standard error carries.
    text: Line,
}

/// `seccomp`: a report of the seccomp filter's.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Seccomp {
    /// Which report: `denied`, or `other`.
    report: &'static str,
    /// The syscall's name, where the library knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    syscall: Option<&'static str>,
    /// The syscall's number, in the architecture it was made in.
    #[serde(skip_serializing_if = "Option::is_none")]
    number: Option<i64>,
    /// That architecture, as the audit architecture value, in hexadecimal.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_arch: Option<String>,
    /// The thread that made the call, by the host's id for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    thread: Option<u32>,
    /// The thread's command name, where it could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    /// The call's six arguments, in hexadecimal, since most are addresses
    /// beyond the integers a JSON reader is sure to hold exactly.
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<[String; 6]>,
    /// The errno the call was refused with; see [`errno_name`].
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<String>,
    /// The line standard error carries.
    text: Line,
}

/// `dropped`: reports were dropped where nothing took them in time.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Dropped {
    /// Whose reports: `network` for the stack's queue, `seccomp` for the
    /// filter's, and `fcage` for the queue of `fcage`'s own writer.
    source: &'static str,
    /// How many.
    count: u64,
    /// The line standard error carries.
    text: Line,
}

/// `count` reports, in words: "1 report", "3 reports".
fn reports(count: u64) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} report{plural}")
}

/// `provision`: a provisioning run's progress, or what a command it ran wrote.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Provision {
    /// `progress`, or `output`.
    report: &'static str,
    /// A progress line, as standard error carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<Line>,
    /// Which of the command's streams the output came from: `stdout` or
    /// `stderr`.
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<&'static str>,
    /// The output, as the command wrote it, which need not end a line.
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Bytes>,
}

/// `warning`: a line of `fcage`'s own that is neither a report nor an outcome.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Warning {
    /// The line standard error carries.
    text: Line,
}

/// `exited`: the command ended, or its timeout expired.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Exited {
    /// The command's exit code, where it exited.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<i32>,
    /// The signal that ended it, by number, where one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    /// Whether that signal left a core dump.
    core_dumped: bool,
    /// Whether `--timeout` expired first. The command's own status is then
    /// left out, whatever became of the command afterwards, as the exit
    /// status is 124 whatever it was.
    timed_out: bool,
    /// `fcage`'s exit status.
    shell_code: u8,
    /// What the command and its descendants used, where anything was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

/// What a command used, as `exited` carries it, and `failed` where the outcome
/// was lost: [`ResourceUsage`], a member for each figure the launch read.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Usage {
    /// Processor time in user mode, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    user_time_us: Option<u64>,
    /// Processor time in the kernel, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    system_time_us: Option<u64>,
    /// The largest resident set of any collected process, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_rss_bytes: Option<u64>,
    /// The cgroup's processor time in user mode, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_user_time_us: Option<u64>,
    /// The cgroup's processor time in the kernel, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_system_time_us: Option<u64>,
    /// The cgroup's peak memory, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_peak_memory_bytes: Option<u64>,
    /// The most processes the cgroup held at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_peak_processes: Option<u64>,
    /// How many processes the cgroup's memory limit killed.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_oom_kills: Option<u64>,
    /// How many forks the cgroup's process limit refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup_refused_processes: Option<u64>,
}

/// `failed`: a failure that decides `fcage`'s exit status.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Failed {
    /// What failed; see [`Fault`] for the names.
    error: &'static str,
    /// The setup step that failed, where the failure names one; see
    /// [`step_name`].
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    /// The errno beneath the failure, where there is one; see
    /// [`errno_name`].
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<String>,
    /// `fcage`'s exit status.
    shell_code: u8,
    /// What the command and its descendants used, where the failure lost the
    /// command's outcome and anything was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Box<Usage>>,
    /// The line standard error carries.
    text: Line,
}

/// `serving`: a session's server listens on its socket, its sandbox started.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Serving {
    /// The socket's path, as `--serve` named it.
    socket: Bytes,
    /// The host's process id of the sandbox's init.
    pid: u32,
    /// The line standard error carries.
    text: Line,
}

/// `ended`: a session's server is done, its sandbox ended and its socket
/// removed.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SessionEnded {
    /// Why: `stop`, a request; `signal`, a signal to the server; `closed`,
    /// the end of `--serve-until-closed`'s input; or `sandbox-ended`, the
    /// sandbox's own end.
    reason: &'static str,
    /// The signal, by number, for `signal`, or the one that ended the
    /// sandbox's init, for `sandbox-ended`.
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    /// The init's exit code, for `sandbox-ended` where it exited.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<i32>,
    /// `fcage`'s exit status.
    shell_code: u8,
    /// The line standard error carries: only for `sandbox-ended`, since every
    /// other end is one the caller asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<Line>,
}

/// `asking`: the socket `--netstack-ask` names listens for the clients that
/// answer the network stack's requests.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Asking {
    /// The socket's path, as `--netstack-ask` named it.
    socket: Bytes,
    /// The line standard error carries.
    text: Line,
}

/// `asked`: the network stack asks about a destination before it refuses it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Asked {
    /// The request's id, which its `answered` carries too.
    id: String,
    /// What is asked, as the request's own params state it.
    #[serde(flatten)]
    requested: Requested,
}

/// What a request of the network stack's asks: the members of `asked`, and the
/// params of the request a client of the ask socket is sent.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Requested {
    /// `tcp` or `udp`, for a flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<&'static str>,
    /// The destination's address and port, for a flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    destination: Option<String>,
    /// The name the sandbox asked for, or the one a flow's destination was
    /// resolved from.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Whether a flow's destination is a local address. A name asked for is not
    /// resolved before the answer, so nothing says where it leads.
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<bool>,
    /// The rule an answer allows or refuses, as a rule is written.
    rule: String,
    /// The whole seconds left to answer in, rounded up, where the time has an
    /// end.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
    /// The line standard error carries.
    text: Line,
}

impl Requested {
    /// What `request`, known to `fcage`'s clients as `id`, asks.
    pub fn of(id: &str, request: &NetStackRequest) -> Requested {
        let rule = request.suggested().to_string();
        let destination = request.destination();
        let mut requested = Requested {
            transport: None,
            destination: None,
            name: None,
            local: None,
            expires_in: seconds_left(request.time_left()),
            text: Line::of(format_args!(
                "fcage: {id}: the sandbox asks for {destination}; allowing it adds the rule {rule}"
            )),
            rule,
        };
        match destination {
            RequestedDestination::Name { name, .. } => requested.name = Some(name.clone()),
            RequestedDestination::Flow {
                transport,
                destination,
                name,
                local,
                ..
            } => {
                requested.transport = Some(transport_name(*transport));
                requested.destination = Some(destination.to_string());
                requested.name.clone_from(name);
                requested.local = Some(*local);
            }
            _ => {}
        }
        requested
    }
}

/// `left`, what a request has left of its time, in whole seconds rounded up, or
/// `None` where its time has no end.
fn seconds_left(left: Duration) -> Option<u64> {
    let begun = u64::from(left.subsec_nanos() > 0);
    (left != Duration::MAX).then(|| left.as_secs().saturating_add(begun))
}

/// `answered`: a request of the network stack's was answered, or was not in
/// time.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Answered {
    /// The request's id, from its `asked`.
    id: String,
    /// The rule it was about, as a rule is written.
    rule: String,
    /// `allowed`, `refused` or `unanswered`.
    outcome: &'static str,
    /// The host's process id of the client that answered, where its connection
    /// names one: the process that connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    /// The line standard error carries.
    text: Line,
}

/// What became of a request of the network stack's, as [`Event::answered`]
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A client allowed its rule: the process with this pid, where its
    /// connection names one.
    Allowed(Option<u32>),
    /// A client refused it.
    Refused(Option<u32>),
    /// Nobody answered in the time it had.
    Expired,
    /// Nobody had answered when the run ended.
    RunEnded,
}

/// `granted`: the rules the run's answers allowed, at its end.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Granted {
    /// The rules, as a profile's `[netstack]` table spells them, in the order
    /// they were first allowed.
    rules: Vec<String>,
    /// The line standard error carries.
    text: Line,
}

/// Why a session ended, as [`Event::ended`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// A `stop` request.
    Stop,
    /// A signal to the server, by number.
    Signal(i32),
    /// `--serve-until-closed`'s input reached its end.
    Closed,
    /// The sandbox ended on its own, with its init's status.
    SandboxEnded(ExitStatus),
}

/// What a failure names, for [`Event::failed`]: what failed, the setup step
/// and the errno where it carries them, and its message.
///
/// `error` is one of:
///
/// - the library's [`Error`] variant in kebab case ([`error_kind`]);
/// - `usage`, for a command line `fcage` refuses;
/// - `relay`, for a relay of the command's standard streams or of its
///   terminal that failed;
/// - `reader-gone`, for a reader of what the run writes that went away;
/// - `netstack` and `provision`, for the network stack's and a provisioner's
///   own failures;
/// - `fcage`, for any other failure of `fcage`'s own.
///
/// `fcage --exec` writes a `failed` of its session's as well, whose `error` is
/// the code of the session's refusal; see [`client`](crate::client).
#[derive(Debug, Clone)]
pub struct Fault {
    /// What failed.
    pub error: &'static str,
    /// The setup step, where the failure names one.
    pub step: Option<String>,
    /// The errno's name, where there is one.
    pub errno: Option<String>,
    /// The message, without `fcage: `.
    pub message: String,
    /// What the command used, where its outcome was lost; see
    /// [`using`](Self::using). Boxed, since few failures have one and every
    /// result that can hold a failure is sized for it.
    pub usage: Option<Box<Usage>>,
}

impl Fault {
    /// A failure of `error`'s kind that names no step or errno.
    pub fn plain(error: &'static str, message: String) -> Fault {
        Fault {
            error,
            step: None,
            errno: None,
            message,
            usage: None,
        }
    }

    /// A failure carried by `source`, of `error`'s kind, naming the errno
    /// beneath it where there is one.
    pub fn of(error: &'static str, source: &(dyn std::error::Error + 'static)) -> Fault {
        Fault {
            error,
            step: None,
            errno: errno_in(source),
            message: ferroday_cage::ErrorChain::new(source).to_string(),
            usage: None,
        }
    }

    /// A failure of `error`'s kind while `doing` something, carried by
    /// `source`: the message says what was being done and then the cause, and
    /// the errno beneath the cause is named where there is one.
    ///
    /// The form for a failure `fcage` meets on its own account, which has no
    /// error type of its own to name its subject: rendering the cause into the
    /// message instead would leave the event without its errno.
    pub fn doing(
        error: &'static str,
        doing: impl std::fmt::Display,
        source: &(dyn std::error::Error + 'static),
    ) -> Fault {
        let Fault { errno, message, .. } = Fault::of(error, source);
        Fault {
            error,
            step: None,
            errno,
            message: format!("{doing}: {message}"),
            usage: None,
        }
    }

    /// A failure of the library's, by its variant, its step, and its errno.
    ///
    /// Where the AppArmor profile `fcage` ships decides the failure, the
    /// message ends with what to do about it, which the library cannot know:
    /// [`apparmor::advice`](crate::apparmor::advice).
    pub fn of_cage(error: &Error) -> Fault {
        let mut fault = Fault {
            step: step_of(error),
            ..Fault::of(error_kind(error), error)
        };
        if let Some(advice) = crate::apparmor::advice(error) {
            fault.message = format!("{}; {advice}", fault.message);
        }
        fault
    }

    /// The failure of a wait that lost the command's outcome, with what the
    /// command used by then.
    ///
    /// A supervisor that was killed reported nothing, but the sandbox's cgroup
    /// outlives it, and its counts can say why: a memory limit that killed the
    /// command's processes and the supervisor with them reads the same as any
    /// other lost supervisor without them.
    pub fn using(self, usage: Option<&ResourceUsage>) -> Fault {
        Fault {
            usage: usage.map(|usage| Box::new(Usage::of(usage))),
            ..self
        }
    }
}

/// A byte string, which a reader takes back exactly.
///
/// Bytes that are valid UTF-8 are a JSON string. Any others are an object,
/// `{"base64": "..."}`, in RFC 4648's standard alphabet with padding, so a
/// path or an output that is not text is neither refused nor changed.
#[derive(Debug, Clone)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    /// `path` as the byte string it is.
    pub fn of_path(path: &Path) -> Bytes {
        Bytes(path.as_os_str().as_bytes().to_vec())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => serializer.serialize_str(text),
            Err(_) => {
                let mut object = serializer.serialize_map(Some(1))?;
                object.serialize_entry("base64", &base64(&self.0))?;
                object.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Bytes {
    /// Reads either spelling [`Bytes`] writes: a string, as its UTF-8 bytes,
    /// or `{"base64": "..."}`, decoded, and nothing else.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        deserializer.deserialize_any(BytesVisitor)
    }
}

/// The visitor behind [`Bytes`]'s `Deserialize`.
struct BytesVisitor;

impl<'de> Visitor<'de> for BytesVisitor {
    type Value = Bytes;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(r#"a string, or {"base64": "..."} for bytes that are not UTF-8"#)
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Bytes, E> {
        Ok(Bytes(text.as_bytes().to_vec()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Bytes, A::Error> {
        let mut decoded = None;
        while let Some(key) = map.next_key::<String>()? {
            if key != "base64" {
                return Err(de::Error::unknown_field(&key, &["base64"]));
            }
            if decoded.is_some() {
                return Err(de::Error::duplicate_field("base64"));
            }
            let text: String = map.next_value()?;
            decoded = Some(unbase64(&text).ok_or_else(|| {
                de::Error::invalid_value(
                    de::Unexpected::Str(&text),
                    &"base64 in RFC 4648's standard alphabet, padded",
                )
            })?);
        }
        decoded
            .map(Bytes)
            .ok_or_else(|| de::Error::missing_field("base64"))
    }
}

/// `bytes` in base64, as RFC 4648 section 4 defines it: the standard alphabet,
/// padded.
///
/// A second answer to the library's `provision::alpine::base64::encode`, which
/// is private to the Alpine layer: `fcage` is a crate apart, and this and
/// [`unbase64`] are the encoder its event stream and its listings need and the
/// decoder a session's requests need.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let mut packed = 0u32;
        for (at, byte) in group.iter().enumerate() {
            packed |= u32::from(*byte) << (16 - 8 * at);
        }
        // One character per six bits of input the group holds, and a pad
        // character for each it does not.
        for at in 0..=group.len() {
            out.push(char::from(
                ALPHABET[(packed >> (18 - 6 * at)) as usize & 0x3f],
            ));
        }
        for _ in group.len()..3 {
            out.push('=');
        }
    }
    out
}

/// `text` read back from base64 as [`base64`] writes it: RFC 4648's standard
/// alphabet, padded to a whole number of four-character groups, with the bits a
/// padded group leaves over zero. `None` for anything else, so one byte string
/// has one spelling.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    let value = |character: u8| -> Option<u32> {
        Some(u32::from(match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let text = text.as_bytes();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let groups = text.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (at, group) in text.chunks(4).enumerate() {
        let padding = group
            .iter()
            .rev()
            .take_while(|&&character| character == b'=')
            .count();
        if padding > 2 || (padding > 0 && at + 1 != groups) {
            return None;
        }
        let mut packed = 0u32;
        for (place, &character) in group[..4 - padding].iter().enumerate() {
            packed |= value(character)? << (18 - 6 * place);
        }
        if padding > 0 && packed & ((1 << (8 * padding)) - 1) != 0 {
            return None;
        }
        for place in 0..3 - padding {
            out.push((packed >> (16 - 8 * place)) as u8);
        }
    }
    Some(out)
}

impl Exited {
    /// The command ended with `status`, or with `None` its timeout expired,
    /// `fcage` reports `shell_code`, and the command used `usage`: the members
    /// of an `exited` event, and of a session's answer to an `exec`.
    pub fn of(status: Option<ExitStatus>, usage: Option<&ResourceUsage>, shell_code: u8) -> Exited {
        Exited {
            code: status.and_then(|status| status.code()),
            signal: status.and_then(|status| status.signal()),
            core_dumped: status.is_some_and(|status| status.core_dumped()),
            timed_out: status.is_none(),
            shell_code,
            usage: usage.map(Usage::of),
        }
    }
}

impl Event {
    /// `hello`, for the start of a stream.
    pub fn hello() -> Event {
        Event::Hello(release())
    }

    /// `started`, for a command released with `pid` the handle's process.
    pub fn started(pid: u32) -> Event {
        Event::Started(Started { pid })
    }

    /// `published`, for the sandbox's `guest_port` bound at `address` on the
    /// host. `chosen` says the kernel chose the port, which is the only case
    /// standard error says anything of, since the caller named every other.
    pub fn published(guest_port: u16, address: SocketAddr, chosen: bool) -> Event {
        Event::Published(Published {
            guest_port,
            address: address.to_string(),
            line: chosen.then(|| {
                Line::of(format_args!(
                    "fcage: publishing the sandbox's port {guest_port} on {address}"
                ))
            }),
        })
    }

    /// `dropped`: `count` reports `producer`'s queue had no room for, which it
    /// dropped. `source` names the producer in the event, and `producer` in its
    /// line: "the seccomp filter", "the network stack".
    pub fn queue_full(source: &'static str, producer: &str, count: u64) -> Event {
        Event::dropped(
            source,
            count,
            format!(
                "fcage: {producer} dropped {} its queue had no room for",
                reports(count)
            ),
        )
    }

    /// `dropped`: `count` reports `fcage`'s own writer dropped while `reader`
    /// was not taking them: "standard error", "the connection".
    pub fn not_taken(reader: &str, count: u64) -> Event {
        Event::dropped(
            "fcage",
            count,
            format!(
                "fcage: dropped {} while {reader} was not taking them",
                reports(count)
            ),
        )
    }

    /// `dropped`: `count` of `source`'s reports, as `text` says.
    fn dropped(source: &'static str, count: u64, text: String) -> Event {
        Event::Dropped(Dropped {
            source,
            count,
            text: Line::of(text),
        })
    }

    /// `provision`: one line of a provisioning run's progress.
    pub fn progress(text: impl std::fmt::Display) -> Event {
        Event::Provision(Provision {
            report: "progress",
            text: Some(Line::of(text)),
            stream: None,
            output: None,
        })
    }

    /// `provision`: what a command a provisioning run ran wrote to `stream`.
    pub fn command_output(stream: Stream, bytes: &[u8]) -> Event {
        Event::Provision(Provision {
            report: "output",
            text: None,
            stream: Some(match stream {
                Stream::Stdout => "stdout",
                Stream::Stderr => "stderr",
                _ => "other",
            }),
            output: Some(Bytes(bytes.to_vec())),
        })
    }

    /// `warning`: `text`, a line of `fcage`'s own.
    pub fn warning(text: impl std::fmt::Display) -> Event {
        Event::Warning(Warning {
            text: Line::of(text),
        })
    }

    /// `exited`: the command ended with `status`, or with `None` its timeout
    /// expired, `fcage` exits `shell_code`, and the command used `usage`.
    pub fn exited(
        status: Option<ExitStatus>,
        usage: Option<&ResourceUsage>,
        shell_code: u8,
    ) -> Event {
        Event::Exited(Exited::of(status, usage, shell_code))
    }

    /// `failed`: `failure`, after which `fcage` exits `shell_code`.
    pub fn failed(failure: Fault, shell_code: u8) -> Event {
        Event::Failed(Failed {
            error: failure.error,
            step: failure.step,
            errno: failure.errno,
            shell_code,
            usage: failure.usage,
            text: Line::of(format_args!("fcage: {}", failure.message)),
        })
    }

    /// `serving`: the session's server listens on `socket`, and its sandbox's
    /// init is `pid`.
    pub fn serving(socket: &Path, pid: u32) -> Event {
        Event::Serving(Serving {
            socket: Bytes::of_path(socket),
            pid,
            text: Line::of(format_args!("fcage: serving on {}", socket.display())),
        })
    }

    /// `ended`: the session ended for `reason`, and `fcage` exits
    /// `shell_code`.
    pub fn ended(reason: EndReason, shell_code: u8) -> Event {
        let (name, signal, code, text) = match reason {
            EndReason::Stop => ("stop", None, None, None),
            EndReason::Signal(signal) => ("signal", Some(signal), None, None),
            EndReason::Closed => ("closed", None, None, None),
            EndReason::SandboxEnded(status) => (
                "sandbox-ended",
                status.signal(),
                status.code(),
                Some(Line::of(format_args!(
                    "fcage: the sandbox ended ({status}), and the session with it"
                ))),
            ),
        };
        Event::Ended(SessionEnded {
            reason: name,
            signal,
            code,
            shell_code,
            text,
        })
    }

    /// `asking`: the clients that answer the network stack's requests are
    /// served on `socket`.
    pub fn asking(socket: &Path) -> Event {
        Event::Asking(Asking {
            socket: Bytes::of_path(socket),
            text: Line::of(format_args!(
                "fcage: asking on {} before a destination is refused",
                socket.display()
            )),
        })
    }

    /// `asked`: the network stack makes the request known as `id`, which asks
    /// what `requested` says.
    pub fn asked(id: &str, requested: Requested) -> Event {
        Event::Asked(Box::new(Asked {
            id: id.to_owned(),
            requested,
        }))
    }

    /// `answered`: the request known as `id`, about `rule`, came to `outcome`.
    pub fn answered(id: &str, rule: &str, outcome: Outcome) -> Event {
        let by = |pid: Option<u32>| match pid {
            Some(pid) => format!(" by process {pid}"),
            None => String::new(),
        };
        let (name, pid, text) = match outcome {
            Outcome::Allowed(pid) => ("allowed", pid, format!("{rule} is allowed{}", by(pid))),
            Outcome::Refused(pid) => ("refused", pid, format!("{rule} is refused{}", by(pid))),
            Outcome::Expired => (
                "unanswered",
                None,
                format!(
                    "{rule} is refused, as nobody answered in time; an answer still counts for \
                     the next attempt"
                ),
            ),
            Outcome::RunEnded => (
                "unanswered",
                None,
                format!("nobody had answered about {rule} when the run ended"),
            ),
        };
        Event::Answered(Answered {
            id: id.to_owned(),
            rule: rule.to_owned(),
            outcome: name,
            pid,
            text: Line::of(format_args!("fcage: {id}: {text}")),
        })
    }

    /// `granted`: the run's answers allowed `rules`.
    pub fn granted(rules: Vec<String>) -> Event {
        let allow = toml::Value::from(rules.clone());
        Event::Granted(Granted {
            text: Line::of(format_args!(
                "fcage: allowed while it ran, for a profile's [netstack] table to keep: allow = \
                 {allow}"
            )),
            rules,
        })
    }

    /// The line standard error carries for the event, where it carries one.
    pub fn text(&self) -> Option<&Line> {
        match self {
            Event::Hello(_) | Event::Started(_) | Event::Exited(_) => None,
            Event::Published(published) => published.line.as_ref(),
            Event::Network(network) => Some(&network.text),
            Event::Seccomp(seccomp) => Some(&seccomp.text),
            Event::Dropped(dropped) => Some(&dropped.text),
            Event::Provision(provision) => provision.text.as_ref(),
            Event::Warning(warning) => Some(&warning.text),
            Event::Failed(failed) => Some(&failed.text),
            Event::Serving(serving) => Some(&serving.text),
            Event::Ended(ended) => ended.text.as_ref(),
            Event::Asking(asking) => Some(&asking.text),
            Event::Asked(asked) => Some(&asked.requested.text),
            Event::Answered(answered) => Some(&answered.text),
            Event::Granted(granted) => Some(&granted.text),
        }
    }

    /// The event as a line of the stream: its JSON, and a newline.
    pub fn line(&self) -> Vec<u8> {
        // Every member is a string, a number, a boolean, or an object of
        // those, under string keys, so writing one to memory cannot fail.
        json_line(self).expect("an event is always JSON")
    }
}

/// `network`: the network stack's `report`.
pub fn network(report: &NetStackReport) -> Event {
    let mut event = Network {
        report: "other",
        transport: None,
        guest: None,
        destination: None,
        name: None,
        record_type: None,
        admission: None,
        refusal: None,
        rule: None,
        cloud: None,
        server_name: None,
        server_resolved: None,
        reason: None,
        text: Line::of(format_args!("fcage: the network stack {report}")),
    };
    match report {
        NetStackReport::FlowAdmitted {
            transport,
            guest,
            destination,
            name,
            admission,
            ..
        } => {
            event.report = "flow-admitted";
            event.flow(*transport, *guest, *destination, name.as_deref());
            event.admitted(admission);
        }
        NetStackReport::FlowRefused {
            transport,
            guest,
            destination,
            name,
            refusal,
            ..
        } => {
            event.report = "flow-refused";
            event.flow(*transport, *guest, *destination, name.as_deref());
            event.refused(refusal);
        }
        NetStackReport::QuestionRelayed {
            guest,
            name,
            record_type,
            admission,
            ..
        } => {
            event.report = "question-relayed";
            event.question(*guest, name, *record_type);
            event.admitted(admission);
        }
        NetStackReport::QuestionRefused {
            guest,
            name,
            record_type,
            refusal,
            ..
        } => {
            event.report = "question-refused";
            event.question(*guest, name, *record_type);
            event.refused(refusal);
        }
        NetStackReport::QuestionWithheld {
            guest,
            name,
            record_type,
            ..
        } => {
            event.report = "question-withheld";
            event.question(*guest, name, *record_type);
        }
        NetStackReport::ServerAsked {
            transport,
            guest,
            destination,
            name,
            server,
            resolved,
            ..
        } => {
            event.report = "server-asked";
            event.flow(*transport, *guest, *destination, name.as_deref());
            event.server_name = Some(server.clone());
            event.server_resolved = Some(*resolved);
        }
        // A run says what the stack asks as an `asked` of its own, from the
        // request itself, and writes no `network` event of this.
        NetStackReport::DestinationAsked { .. } => event.report = "destination-asked",
        NetStackReport::FlowCut {
            guest,
            destination,
            name,
            ..
        } => {
            event.report = "flow-cut";
            event.flow(Transport::Tcp, *guest, *destination, name.as_deref());
        }
        _ => {}
    }
    Event::Network(Box::new(event))
}

/// `transport` as an event names it.
fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
        _ => "other",
    }
}

impl Network {
    /// Fills in a flow's members.
    fn flow(
        &mut self,
        transport: Transport,
        guest: SocketAddr,
        destination: SocketAddr,
        name: Option<&str>,
    ) {
        self.guest = Some(guest.to_string());
        self.transport = Some(transport_name(transport));
        self.destination = Some(destination.to_string());
        self.name = name.map(str::to_owned);
    }

    /// Fills in a question's members.
    fn question(&mut self, guest: SocketAddr, name: &str, record_type: u16) {
        self.guest = Some(guest.to_string());
        self.name = Some(name.to_owned());
        self.record_type = Some(record_type);
    }

    /// Names why the stack admitted a flow or a question.
    fn admitted(&mut self, admission: &FlowAdmission) {
        self.admission = Some(match admission {
            FlowAdmission::Default => "default",
            FlowAdmission::Allowed { rule, .. } => {
                self.rule = Some(rule.to_string());
                "allowed"
            }
            FlowAdmission::HostLoopback => "host-loopback",
            FlowAdmission::Granted { rule, .. } => {
                self.rule = Some(rule.to_string());
                "granted"
            }
            _ => "other",
        });
    }

    /// Names why the stack refused a flow or a question, and what the
    /// refusal carries.
    fn refused(&mut self, refusal: &FlowRefusal) {
        self.refusal = Some(match refusal {
            FlowRefusal::NotAllowed => "not-allowed",
            FlowRefusal::Denied { rule, .. } => {
                self.rule = Some(rule.to_string());
                "denied"
            }
            FlowRefusal::Loopback => "loopback",
            FlowRefusal::LinkLocal => "link-local",
            FlowRefusal::Multicast => "multicast",
            FlowRefusal::Broadcast => "broadcast",
            FlowRefusal::Unspecified => "unspecified",
            FlowRefusal::EmbeddedIpv4 => "embedded-ipv4",
            FlowRefusal::InstanceServices { cloud, .. } => {
                self.cloud = Some(*cloud);
                "instance-services"
            }
            FlowRefusal::GuestNetwork => "guest-network",
            FlowRefusal::GatewayUnmapped => "gateway-unmapped",
            FlowRefusal::ProtocolDisabled => "protocol-disabled",
            FlowRefusal::TooManyFlows => "too-many-flows",
            FlowRefusal::TooManyQuestions => "too-many-questions",
            FlowRefusal::NotResolved => "not-resolved",
            FlowRefusal::PrivateBehindName { rule, .. } => {
                self.rule = Some(rule.to_string());
                "private-behind-name"
            }
            FlowRefusal::NameOverUdp { rule, .. } => {
                self.rule = Some(rule.to_string());
                "name-over-udp"
            }
            FlowRefusal::ServerNameNotAllowed { name, .. } => {
                self.server_name = Some(name.clone());
                "server-name-not-allowed"
            }
            FlowRefusal::ServerNameDenied { name, rule, .. } => {
                self.server_name = Some(name.clone());
                self.rule = Some(rule.to_string());
                "server-name-denied"
            }
            FlowRefusal::ServerNameUnfinished => "server-name-unfinished",
            FlowRefusal::ServerNameUnreadable { reason, .. } => {
                self.reason = Some(*reason);
                "server-name-unreadable"
            }
            FlowRefusal::ServerNameEnded => "server-name-ended",
            FlowRefusal::Declined { rule, .. } => {
                self.rule = Some(rule.to_string());
                "declined"
            }
            FlowRefusal::ServerNameDeclined { name, rule, .. } => {
                self.server_name = Some(name.clone());
                self.rule = Some(rule.to_string());
                "server-name-declined"
            }
            FlowRefusal::Unanswered => "unanswered",
            FlowRefusal::TooManyAsked => "too-many-asked",
            _ => "other",
        });
    }
}

/// `seccomp`: the seccomp filter's `report`.
pub fn seccomp(report: &SeccompReport) -> Event {
    let mut event = Seccomp {
        report: "other",
        syscall: None,
        number: None,
        audit_arch: None,
        thread: None,
        command: None,
        arguments: None,
        errno: None,
        text: Line::of(format_args!("fcage: the seccomp filter {report}")),
    };
    if let SeccompReport::Denied {
        syscall,
        name,
        arch,
        thread,
        command,
        arguments,
        errno,
        ..
    } = report
    {
        event.report = "denied";
        event.syscall = *name;
        event.number = Some(*syscall);
        event.audit_arch = Some(format!("{arch:#x}"));
        event.thread = Some(*thread);
        event.command.clone_from(command);
        event.arguments = Some(arguments.map(|argument| format!("{argument:#x}")));
        event.errno = Some(errno_name(i32::from(*errno)));
    }
    Event::Seccomp(Box::new(event))
}

impl Usage {
    /// The figures `usage` holds.
    fn of(usage: &ResourceUsage) -> Usage {
        let micros = |time: Option<Duration>| {
            time.map(|time| u64::try_from(time.as_micros()).unwrap_or(u64::MAX))
        };
        Usage {
            user_time_us: micros(usage.user_time),
            system_time_us: micros(usage.system_time),
            peak_rss_bytes: usage.peak_rss_bytes,
            cgroup_user_time_us: micros(usage.cgroup_user_time),
            cgroup_system_time_us: micros(usage.cgroup_system_time),
            cgroup_peak_memory_bytes: usage.cgroup_peak_memory_bytes,
            cgroup_peak_processes: usage.cgroup_peak_processes,
            cgroup_oom_kills: usage.cgroup_oom_kills,
            cgroup_refused_processes: usage.cgroup_refused_processes,
        }
    }
}

/// The library's [`Error`] variant, in kebab case, or `other` for one this
/// release of `fcage` does not name.
pub fn error_kind(error: &Error) -> &'static str {
    match error {
        Error::Config(_) => "config",
        Error::UsernsUnavailable { .. } => "userns-unavailable",
        Error::NamespaceLimitReached { .. } => "namespace-limit-reached",
        Error::KeyQuotaExhausted { .. } => "key-quota-exhausted",
        Error::Setup { .. } => "setup",
        Error::Spawn { .. } => "spawn",
        Error::Wait { .. } => "wait",
        Error::SupervisorLost => "supervisor-lost",
        Error::Signal { .. } => "signal",
        Error::KillHandle { .. } => "kill-handle",
        Error::IdentityMap(_) => "identity-map",
        Error::Terminal { .. } => "terminal",
        Error::TerminalsExhausted { .. } => "terminals-exhausted",
        Error::StreamIsDirectory { .. } => "stream-is-directory",
        Error::ListenRefused { .. } => "listen-refused",
        Error::Listen { .. } => "listen",
        Error::ProcfsRefused { .. } => "procfs-refused",
        Error::CgroupRefused { .. } => "cgroup-refused",
        Error::Cgroup { .. } => "cgroup",
        Error::SupervisorUnreceived => "supervisor-unreceived",
        Error::MountRefused { .. } => "mount-refused",
        Error::SeccompListenerHeld { .. } => "seccomp-listener-held",
        Error::SandboxEnded => "sandbox-ended",
        Error::NotDumpable => "not-dumpable",
        Error::LaunchChannel { .. } => "launch-channel",
        Error::SandboxPaused => "sandbox-paused",
        Error::Pause { .. } => "pause",
        Error::Resume { .. } => "resume",
        _ => "other",
    }
}

/// The setup step `error` names, where it names one; see [`step_name`].
fn step_of(error: &Error) -> Option<String> {
    match error {
        Error::Setup { step, .. }
        | Error::NamespaceLimitReached { step, .. }
        | Error::MountRefused { step, .. } => Some(step_name(*step)),
        _ => None,
    }
}

/// A setup step's name: its [`SetupStep`] variant in kebab case, as
/// `mount-overlay` names `SetupStep::MountOverlay`.
///
/// Read from the variant's derived `Debug`, which writes a fieldless variant's
/// name and nothing else, so every step the library adds is named without a
/// release of `fcage`. A step's discriminant is no name for it, since the
/// library numbers steps afresh in any release.
pub fn step_name(step: SetupStep) -> String {
    let mut name = String::new();
    for (at, letter) in format!("{step:?}").chars().enumerate() {
        if letter.is_ascii_uppercase() && at > 0 {
            name.push('-');
        }
        name.push(letter.to_ascii_lowercase());
    }
    name
}

/// The errno's name, as `EACCES`, where the kernel's table names it, and its
/// number in decimal otherwise, so a reader gets a string either way.
pub fn errno_name(errno: i32) -> String {
    syscalls::Errno::new(errno)
        .name()
        .map_or_else(|| errno.to_string(), str::to_owned)
}

/// The name of the first errno in `error`'s chain, itself included, where an
/// OS error is one of its causes.
///
/// A second walk of the chain [`ErrorChain`](ferroday_cage::ErrorChain)
/// renders, since this one asks it a different question: which errno lies
/// beneath, rather than how the layers read. It goes `source()` after
/// `source()` as the rendering does, with one step more: an `io::Error` that
/// wraps another error shows that error's message as its own, and its
/// `source()` is the wrapped error's source, so the wrapped error is the layer
/// asked next.
pub fn errno_in(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut layer = Some(error);
    while let Some(error) = layer {
        layer = error.source();
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if let Some(errno) = io.raw_os_error() {
                return Some(errno_name(errno));
            }
            if let Some(wrapped) = io.get_ref() {
                layer = Some(wrapped);
            }
        }
    }
    None
}

/// Values the unit tests of other modules report.
#[cfg(test)]
pub(crate) mod fixture {
    use super::Usage;

    /// What a cgroup whose memory limit killed `kills` processes counted, with
    /// nothing else read.
    pub(crate) fn oom_killed(kills: u64) -> Usage {
        Usage {
            user_time_us: None,
            system_time_us: None,
            peak_rss_bytes: None,
            cgroup_user_time_us: None,
            cgroup_system_time_us: None,
            cgroup_peak_memory_bytes: None,
            cgroup_peak_processes: None,
            cgroup_oom_kills: Some(kills),
            cgroup_refused_processes: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The members `event` writes, sorted.
    fn members(event: &Event) -> Vec<String> {
        let value: serde_json::Value =
            serde_json::from_slice(&event.line()).expect("the line is JSON");
        value
            .as_object()
            .expect("an event is an object")
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn what_is_left_of_a_request_s_time_is_rounded_up() {
        assert_eq!(seconds_left(Duration::ZERO), Some(0));
        assert_eq!(seconds_left(Duration::from_millis(1)), Some(1));
        assert_eq!(seconds_left(Duration::from_secs(120)), Some(120));
        assert_eq!(seconds_left(Duration::from_millis(119_001)), Some(120));
        assert_eq!(seconds_left(Duration::MAX), None);
    }

    #[test]
    fn each_kind_writes_the_members_it_names() {
        let address: SocketAddr = "127.0.0.1:41234".parse().expect("an address");
        let cases: Vec<(Event, &[&str])> = vec![
            (Event::hello(), &["event", "fcage", "protocol"]),
            (Event::started(7), &["event", "pid"]),
            (
                Event::published(8080, address, true),
                &["address", "event", "guest-port"],
            ),
            (
                Event::dropped("network", 3, "fcage: dropped".into()),
                &["count", "event", "source", "text"],
            ),
            (
                Event::progress("fcage: fetching"),
                &["event", "report", "text"],
            ),
            (
                Event::command_output(Stream::Stderr, b"dpkg says\n"),
                &["event", "output", "report", "stream"],
            ),
            (Event::warning("fcage: careful"), &["event", "text"]),
            (
                Event::exited(Some(ExitStatus::exited(3)), None, 3),
                &["code", "core-dumped", "event", "shell-code", "timed-out"],
            ),
            (
                Event::exited(None, None, 124),
                &["core-dumped", "event", "shell-code", "timed-out"],
            ),
            (
                Event::exited(Some(ExitStatus::signaled(9)), None, 137),
                &["core-dumped", "event", "shell-code", "signal", "timed-out"],
            ),
            (
                Event::failed(Fault::plain("usage", "no command".into()), 2),
                &["error", "event", "shell-code", "text"],
            ),
            (
                Event::asking(std::path::Path::new("/run/ask.sock")),
                &["event", "socket", "text"],
            ),
            (
                Event::answered("ask-1", "example.com", Outcome::Allowed(Some(7))),
                &["event", "id", "outcome", "pid", "rule", "text"],
            ),
            (
                Event::answered("ask-1", "example.com", Outcome::Expired),
                &["event", "id", "outcome", "rule", "text"],
            ),
            (
                Event::granted(vec!["example.com".into()]),
                &["event", "rules", "text"],
            ),
        ];
        for (event, expected) in cases {
            assert_eq!(members(&event), *expected, "{event:?}");
        }
    }

    #[test]
    fn a_kind_and_its_members_are_spelled_in_kebab_case() {
        let line = String::from_utf8(Event::exited(None, None, 124).line()).expect("UTF-8");
        assert_eq!(
            line,
            "{\"event\":\"exited\",\"core-dumped\":false,\"timed-out\":true,\"shell-code\":124}\n"
        );
    }

    #[test]
    fn bytes_are_a_string_where_they_are_text_and_base64_otherwise() {
        let text = serde_json::to_value(Bytes(b"plain text\n".to_vec())).expect("JSON");
        assert_eq!(text, serde_json::json!("plain text\n"));
        let binary = serde_json::to_value(Bytes(b"\xff\xfe\x00name".to_vec())).expect("JSON");
        assert_eq!(binary, serde_json::json!({"base64": "//4AbmFtZQ=="}));
    }

    #[test]
    fn base64_follows_rfc_4648() {
        // RFC 4648 section 10's test vectors.
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, encoded) in vectors {
            assert_eq!(base64(input.as_bytes()), encoded, "{input:?}");
        }
    }

    #[test]
    fn base64_reads_back_what_it_writes_and_nothing_else() {
        for input in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            assert_eq!(
                unbase64(&base64(input.as_bytes())).as_deref(),
                Some(input.as_bytes()),
                "{input:?}"
            );
        }
        let every: Vec<u8> = (0..=255).collect();
        assert_eq!(unbase64(&base64(&every)), Some(every));
        // A length that is no whole group, a character outside the alphabet,
        // padding inside the text or past two, the URL-safe alphabet, and
        // leftover bits that are not zero, which would give one byte string a
        // second spelling.
        for refused in ["Zg", "Zg=", "Zm9v!", "Zg==Zg==", "Z===", "-_8=", "Zh=="] {
            assert_eq!(unbase64(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_byte_string_is_read_in_either_spelling() {
        let read = |text: &str| serde_json::from_str::<Bytes>(text).map(|bytes| bytes.0);
        assert_eq!(read(r#""plain""#).expect("a string"), b"plain");
        assert_eq!(
            read(r#"{"base64": "//4AbmFtZQ=="}"#).expect("base64"),
            b"\xff\xfe\x00name"
        );
        for refused in [
            r#"{"base64": "not base64"}"#,
            r#"{"base64": "Zg==", "base64": "Zg=="}"#,
            r#"{"hex": "00"}"#,
            r#"{}"#,
            "42",
            "null",
        ] {
            assert!(read(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_session_says_it_serves_and_how_it_ended() {
        let serving = Event::serving(std::path::Path::new("/run/user/1000/s.sock"), 4321);
        assert_eq!(members(&serving), ["event", "pid", "socket", "text"]);
        assert_eq!(
            serving.text().map(Line::as_str),
            Some("fcage: serving on /run/user/1000/s.sock")
        );

        let stopped = Event::ended(EndReason::Stop, 0);
        assert_eq!(members(&stopped), ["event", "reason", "shell-code"]);
        assert_eq!(stopped.text(), None, "a stop asked for is not said");
        let signalled = Event::ended(EndReason::Signal(15), 0);
        assert_eq!(
            members(&signalled),
            ["event", "reason", "shell-code", "signal"]
        );
        let ended = Event::ended(EndReason::SandboxEnded(ExitStatus::signaled(9)), 137);
        assert_eq!(
            members(&ended),
            ["event", "reason", "shell-code", "signal", "text"]
        );
        assert_eq!(
            ended.text().map(Line::as_str),
            Some("fcage: the sandbox ended (terminated by signal 9), and the session with it")
        );
    }

    #[test]
    fn a_step_is_named_by_its_variant_in_kebab_case() {
        assert_eq!(step_name(SetupStep::Exec), "exec");
        assert_eq!(step_name(SetupStep::MountOverlay), "mount-overlay");
        assert_eq!(step_name(SetupStep::WriteUidMap), "write-uid-map");
    }

    #[test]
    fn an_errno_is_named_where_the_table_names_it() {
        assert_eq!(errno_name(13), "EACCES");
        assert_eq!(errno_name(4000), "4000");
        let io = std::io::Error::from_raw_os_error(2);
        let wrapped = std::io::Error::other(io);
        assert_eq!(errno_in(&wrapped).as_deref(), Some("ENOENT"));
        assert_eq!(errno_in(&std::io::Error::other("no errno")), None);
    }

    #[test]
    fn a_failure_writes_its_line_as_text() {
        let event = Event::failed(Fault::plain("fcage", "it broke".into()), 125);
        assert_eq!(event.text().map(Line::as_str), Some("fcage: it broke"));
    }

    #[test]
    fn only_a_port_the_kernel_chose_is_said() {
        let address: SocketAddr = "127.0.0.1:41234".parse().expect("an address");
        assert_eq!(
            Event::published(8080, address, true)
                .text()
                .map(Line::as_str),
            Some("fcage: publishing the sandbox's port 8080 on 127.0.0.1:41234")
        );
        assert_eq!(Event::published(8080, address, false).text(), None);
    }

    #[test]
    fn a_count_of_dropped_reports_says_whose_they_were_and_how_many() {
        let said = |event: &Event| {
            let value: serde_json::Value =
                serde_json::from_slice(&event.line()).expect("the line is JSON");
            (
                value["source"].as_str().expect("a source").to_string(),
                value["count"].as_u64().expect("a count"),
                event.text().expect("a line").as_str().to_string(),
            )
        };
        assert_eq!(
            said(&Event::queue_full("seccomp", "the seccomp filter", 1)),
            (
                "seccomp".to_string(),
                1,
                "fcage: the seccomp filter dropped 1 report its queue had no room for".to_string()
            )
        );
        assert_eq!(
            said(&Event::queue_full("network", "the network stack", 12)),
            (
                "network".to_string(),
                12,
                "fcage: the network stack dropped 12 reports its queue had no room for".to_string()
            )
        );
        assert_eq!(
            said(&Event::not_taken("the connection", 1)),
            (
                "fcage".to_string(),
                1,
                "fcage: dropped 1 report while the connection was not taking them".to_string()
            )
        );
        assert_eq!(
            said(&Event::not_taken("standard error", 0)),
            (
                "fcage".to_string(),
                0,
                "fcage: dropped 0 reports while standard error was not taking them".to_string()
            )
        );
    }

    /// Every function that names what the library enumerates names every variant
    /// of it, each in kebab case. The enums are non-exhaustive, so each match
    /// needs a wildcard and cannot say so itself, and a variant the library adds
    /// would read as `other` until this crate named it. The library's API
    /// snapshot, beside this crate, lists the variants.
    #[test]
    fn every_variant_the_library_has_is_named() {
        use std::collections::{BTreeMap, BTreeSet};

        /// The identifier `text` begins with, and what follows it.
        fn identifier(text: &str) -> (&str, &str) {
            text.split_at(
                text.find(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .unwrap_or(text.len()),
            )
        }
        /// `name`, a variant's, in kebab case, as [`step_name`] spells a step
        /// from its `Debug`.
        fn kebab(name: &str) -> String {
            let mut kebab = String::new();
            for (at, letter) in name.chars().enumerate() {
                if letter.is_ascii_uppercase() && at > 0 {
                    kebab.push('-');
                }
                kebab.push(letter.to_ascii_lowercase());
            }
            kebab
        }
        let snapshot = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../ferroday-cage/public-api.txt"),
        )
        .expect("the library's API snapshot is readable");
        let source = include_str!("events.rs");
        for (path, function) in [
            ("ferroday_cage::Error", "error_kind"),
            ("ferroday_cage::NetStackReport", "network"),
            ("ferroday_cage::Transport", "transport_name"),
            ("ferroday_cage::FlowAdmission", "admitted"),
            ("ferroday_cage::FlowRefusal", "refused"),
            ("ferroday_cage::SeccompReport", "seccomp"),
            ("ferroday_cage::provision::Stream", "command_output"),
        ] {
            // A variant's own line, not a line of one of its fields.
            let variants: BTreeSet<&str> = snapshot
                .lines()
                .filter_map(|line| line.split_once(&format!("pub {path}::")))
                .map(|(_, rest)| identifier(rest))
                .filter(|(name, rest)| !name.is_empty() && !rest.starts_with("::"))
                .map(|(name, _)| name)
                .collect();
            assert!(!variants.is_empty(), "the snapshot lists {path}");
            // The function's text, to the brace that closes it at its own
            // indent, and in it what follows each variant up to the next.
            let (before, rest) = source
                .split_once(&format!("fn {function}("))
                .unwrap_or_else(|| panic!("{function} is defined"));
            let line = before.rsplit('\n').next().unwrap_or_default();
            let indent = line.len() - line.trim_start().len();
            let body = rest
                .split_once(&format!("\n{}}}\n", " ".repeat(indent)))
                .map(|(body, _)| body)
                .unwrap_or_else(|| panic!("{function} ends"));
            let name = path.rsplit("::").next().expect("a name");
            let arms: BTreeMap<&str, &str> = body
                .split(&format!("{name}::"))
                .skip(1)
                .map(identifier)
                .collect();
            assert_eq!(
                arms.keys().copied().collect::<BTreeSet<_>>(),
                variants,
                "{function}'s arms, then {path}'s variants"
            );
            for (variant, arm) in arms {
                assert!(
                    arm.contains(&format!("\"{}\"", kebab(variant))),
                    "{function} names {name}::{variant} otherwise: {arm}"
                );
            }
        }
    }
}
