//! Integration tests for `fcage --serve`: a session's socket, who may use it,
//! and the protocol a program speaks to it.
//!
//! Each test starts a server on the host's own root, or on the fixture's where
//! it needs the fixture's tools, its events on its standard output, and drives
//! it through a client of the protocol written here: requests as lines of
//! JSON, descriptors attached to a request's first byte. The tests skip
//! explicitly, on stderr, on a host that cannot create
//! unprivileged user namespaces. Every wait is bounded, so a server that never
//! answers fails its test rather than hanging the suite.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead as _, BufReader, IoSlice, IoSliceMut, Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde_json::{Value, json};

use crate::common::{self, events_in, fcage_path, kinds, probe, pty};
use crate::terminal;

/// How long a test waits for any one thing the server does.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);

/// An `fcage` under test, its events read as it writes them.
pub(super) struct Run {
    /// The process, leading a process group of its own, until
    /// [`finish`](Self::finish) collects it.
    child: Option<Child>,
    /// Its events, read on a thread of their own.
    events: Receiver<Value>,
    /// Every event read so far, in order.
    seen: Vec<Value>,
}

impl Run {
    /// The `fcage` started as `child`, its events on its standard output.
    pub(super) fn of(mut child: Child) -> Run {
        let events = events_of(&mut child);
        Run {
            child: Some(child),
            events,
            seen: Vec::new(),
        }
    }

    /// The next event of `kind`, failing the test past [`PATIENCE`].
    pub(super) fn wait_for(&mut self, kind: &str) -> Value {
        loop {
            let event = self.events.recv_timeout(PATIENCE).unwrap_or_else(|_| {
                panic!("no {kind} event within {PATIENCE:?}; seen {:?}", self.seen)
            });
            self.seen.push(event.clone());
            if event["event"] == kind {
                return event;
            }
        }
    }

    /// Waits for `fcage` to exit, and returns its status, its standard error,
    /// and every event it wrote.
    pub(super) fn finish(mut self) -> (ExitStatus, String, Vec<Value>) {
        let child = self.child.take().expect("the run is collected once");
        let output = common::finish_bounded(child, PATIENCE);
        while let Ok(event) = self.events.recv_timeout(PATIENCE) {
            self.seen.push(event);
        }
        (
            output.status,
            String::from_utf8_lossy(&output.stderr).into_owned(),
            std::mem::take(&mut self.seen),
        )
    }
}

/// An `fcage` a test is done with and did not finish: asked to end, as a signal
/// asks it, and collected, so none outlives its test.
impl Drop for Run {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take()
            && let Ok(None) = child.try_wait()
        {
            let pid = common::pid_of(&child);
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            let _ = child.wait();
        }
    }
}

/// A server under test.
pub(super) struct Server {
    /// The `fcage --serve` process.
    run: Run,
    /// The socket's path.
    pub(super) socket: PathBuf,
    /// The socket's directory, held open so a client reaches a path longer
    /// than a socket's address through it.
    directory: File,
    /// The sandbox's init, from `serving`.
    init: u32,
}

/// A directory for a test's socket, empty, writable by its owner alone.
pub(super) fn socket_directory(test: &str) -> PathBuf {
    let directory = common::scratch_dir(test);
    common::set_mode(&directory, 0o700);
    directory
}

/// `fcage` with `args`, its events on its standard output and its standard
/// error kept, started as the leader of a process group of its own.
pub(super) fn spawn(args: &[&str]) -> Child {
    common::spawn_grouped(
        Command::new(fcage_path())
            .args(["--events", "/dev/stdout"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
}

/// The events `child` writes on its standard output, one JSON value each, read
/// on a thread of their own.
fn events_of(child: &mut Child) -> Receiver<Value> {
    let stdout = child.stdout.take().expect("the events are piped");
    let (sender, events) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { return };
            let event = serde_json::from_str(&line).expect("each event is JSON");
            if sender.send(event).is_err() {
                return;
            }
        }
    });
    events
}

impl Server {
    /// Starts a server on the host's root with `args` besides, its socket in
    /// a directory of `test`'s own, and waits until it serves. `None` where the
    /// host cannot make a sandbox, the skip said.
    pub(super) fn start(test: &str, args: &[&str]) -> Option<Server> {
        Server::start_with(test, args, spawn)
    }

    /// [`start`](Self::start), on the root at `rootfs` in place of the host's:
    /// the fixture's, for a test that needs its tools.
    pub(super) fn start_on(test: &str, rootfs: &str, args: &[&str]) -> Option<Server> {
        let mut all = vec!["--rootfs", rootfs];
        all.extend(args);
        Server::start_with(test, &all, |args| {
            let args: Vec<&str> = args
                .iter()
                .copied()
                .filter(|arg| *arg != "--host-rootfs")
                .collect();
            spawn(&args)
        })
    }

    /// [`start`](Self::start), with `fcage` started by `run`, which is handed
    /// the whole argument list.
    fn start_with(test: &str, args: &[&str], run: impl FnOnce(&[&str]) -> Child) -> Option<Server> {
        if !common::require::userns() {
            return None;
        }
        let directory_path = socket_directory(test);
        let socket = directory_path.join("s.sock");
        let socket_arg = socket.to_str().expect("a UTF-8 scratch path").to_string();
        let mut all = vec!["--serve", socket_arg.as_str(), "--host-rootfs"];
        all.extend(args);
        let run = Run::of(run(&all));
        let directory = File::open(&directory_path).expect("the socket's directory opens");
        let mut server = Server {
            run,
            socket,
            directory,
            init: 0,
        };
        let serving = server.wait_for("serving");
        assert_eq!(serving["socket"], socket_arg, "{serving}");
        server.init = serving["pid"].as_u64().expect("the init's pid") as u32;
        Some(server)
    }

    /// [`start`](Self::start), with the sandbox in a cgroup of its own beneath a
    /// scope of the user's service manager, and that parent's path. `fcage` moves
    /// into a leaf of the scope first, as the guide's chapter on hardening has a
    /// caller do. `None` where there is no manager to delegate a scope, too.
    fn start_in_a_cgroup(test: &str, args: &[&str]) -> Option<(Server, PathBuf)> {
        const SCOPE: [&str; 6] = ["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"];
        const MOVED: &str = r#"parent=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup) &&
            mkdir "$parent/caller" &&
            echo 0 > "$parent/caller/cgroup.procs" &&
            exec "$0" --cgroup-parent "$parent" "$@""#;

        let delegated = Command::new("systemd-run")
            .args(SCOPE)
            .arg("/bin/true")
            .stdin(Stdio::null())
            .output();
        if !delegated.is_ok_and(|output| output.status.success()) {
            common::require::CGROUP
                .skip("systemd-run --user --scope -p Delegate=yes starts no scope here");
            return None;
        }
        let server = Server::start_with(test, args, |args| {
            common::spawn_grouped(
                Command::new("systemd-run")
                    .args(SCOPE)
                    .args(["/bin/sh", "-c", MOVED])
                    .arg(fcage_path())
                    .args(["--events", "/dev/stdout"])
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
            )
        })?;
        // The sandbox's init runs in `<parent>/fcage-<unique>/sandbox`.
        let line = std::fs::read_to_string(format!("/proc/{}/cgroup", server.init))
            .expect("the init's cgroup reads");
        let leaf = line
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .expect("a cgroup v2 membership");
        let cgroup = Path::new("/sys/fs/cgroup")
            .join(leaf)
            .parent()
            .expect("the leaf is beneath the sandbox's cgroup")
            .to_path_buf();
        Some((server, cgroup))
    }

    /// The next event of `kind`, failing the test past [`PATIENCE`].
    pub(super) fn wait_for(&mut self, kind: &str) -> Value {
        self.run.wait_for(kind)
    }

    /// The socket's path as this process reaches it: through the directory's
    /// descriptor, however long the scratch path is.
    fn reachable(&self) -> PathBuf {
        common::through_descriptor(&self.directory).join("s.sock")
    }

    /// A client connected to the server.
    pub(super) fn connect(&self) -> Client {
        Client::connect(&self.reachable())
    }

    /// Waits for the server to exit, and returns its status, its standard
    /// error, and every event it wrote.
    pub(super) fn finish(self) -> (ExitStatus, String, Vec<Value>) {
        self.run.finish()
    }

    /// Sends the server `signal`.
    fn signal(&self, signal: rustix::process::Signal) {
        rustix::process::kill_process(self.pid(), signal).expect("the server is signalled");
    }

    /// The server's own process.
    fn pid(&self) -> rustix::process::Pid {
        common::pid_of(self.run.child.as_ref().expect("the server runs"))
    }

    /// How many threads the server's process holds, and how many descriptors.
    fn holds(&self) -> (usize, usize) {
        let pid = self.pid().as_raw_nonzero();
        let count = |what: &str| {
            std::fs::read_dir(format!("/proc/{pid}/{what}"))
                .expect("the server's process is readable")
                .count()
        };
        (count("task"), count("fd"))
    }

    /// Waits until the server holds what `base` says, and no more, failing the
    /// test past [`PATIENCE`].
    fn settles_to(&self, base: (usize, usize), what: &str) {
        let mut holds = (0, 0);
        let settled = common::wait::within(PATIENCE, || {
            holds = self.holds();
            holds == base
        });
        assert!(
            settled,
            "{what}: the server holds {holds:?} threads and descriptors, not {base:?}"
        );
    }
}

/// A client of a session, or of another socket that speaks its protocol.
pub(super) struct Client {
    /// Where requests are written.
    stream: UnixStream,
    /// Where messages are read.
    reader: BufReader<UnixStream>,
}

impl Client {
    /// A client connected to the socket at `path`.
    pub(super) fn connect(path: &Path) -> Client {
        let stream = UnixStream::connect(path).expect("the client connects");
        stream
            .set_read_timeout(Some(PATIENCE))
            .expect("a read timeout");
        Client {
            reader: BufReader::new(stream.try_clone().expect("the stream clones")),
            stream,
        }
    }

    /// Shuts the sending side: nothing more is asked.
    pub(super) fn half_close(&mut self) {
        self.stream
            .shutdown(std::net::Shutdown::Write)
            .expect("the sending side is shut");
    }

    /// Sends `request` as a line.
    pub(super) fn send(&mut self, request: &Value) {
        let mut line = serde_json::to_vec(request).expect("JSON");
        line.push(b'\n');
        self.stream.write_all(&line).expect("the request is sent");
    }

    /// Sends `request` with `fds` attached to its first byte, in one message.
    fn send_with(&mut self, request: &Value, fds: &[BorrowedFd<'_>]) {
        let mut line = serde_json::to_vec(request).expect("JSON");
        line.push(b'\n');
        send_fds(&self.stream, &line, fds);
    }

    /// The next message, or `None` at the end of the connection.
    pub(super) fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => Some(serde_json::from_str(&line).expect("each message is JSON")),
            Err(error) => panic!("no message within {PATIENCE:?}: {error}"),
        }
    }

    /// Reads up to the response to request `id`, and returns it with the
    /// events before it.
    fn response(&mut self, id: u64) -> (Vec<Value>, Value) {
        let mut events = Vec::new();
        loop {
            let message = self
                .next()
                .unwrap_or_else(|| panic!("the connection closed before answering {id}"));
            if message.get("event").is_some() {
                events.push(message);
            } else {
                assert_eq!(
                    message["id"], id,
                    "a response to another request: {message}"
                );
                return (events, message);
            }
        }
    }

    /// Sends `request` and returns its response, with the events before it.
    pub(super) fn call(&mut self, request: &Value) -> (Vec<Value>, Value) {
        self.send(request);
        self.response(request["id"].as_u64().expect("a numeric id"))
    }

    /// Sends requests without reading what they are answered with, until the
    /// server ends the connection, failing the test where it has not within
    /// [`PATIENCE`].
    fn flood(&mut self) {
        self.stream
            .set_write_timeout(Some(PATIENCE))
            .expect("a write timeout");
        let requests = b"{\"id\":1,\"method\":\"hello\"}\n".repeat(64);
        let error = loop {
            if let Err(error) = self.stream.write_all(&requests) {
                break error;
            }
        };
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ),
            "the server did not end a connection its client does not read: {error}"
        );
    }
}

/// Sends `bytes` on `stream` in one message, with `fds` attached.
fn send_fds(stream: &UnixStream, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
    }
    let sent = rustix::net::sendmsg(
        stream,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::empty(),
    )
    .expect("the message is sent");
    assert_eq!(sent, bytes.len(), "one message is sent whole");
}

/// The next message on `stream`, read a byte at a time, with the descriptors
/// that arrived with it. For a connection whose buffered reader holds nothing.
fn receive_with_fds(stream: &UnixStream) -> (Value, Vec<OwnedFd>) {
    let mut line = Vec::new();
    let mut fds = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let received = rustix::net::recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
        .unwrap_or_else(|errno| panic!("no message within {PATIENCE:?}: {errno}"));
        assert_eq!(received.bytes, 1, "the connection closed inside a message");
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(rights) = message {
                fds.extend(rights);
            }
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    (
        serde_json::from_slice(&line).expect("each message is JSON"),
        fds,
    )
}

/// A pipe, as its read and write ends.
fn pipe() -> (OwnedFd, OwnedFd) {
    rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe")
}

/// Everything `read_end` holds until every writer has closed it.
fn read_all(read_end: OwnedFd) -> Vec<u8> {
    let mut bytes = Vec::new();
    File::from(read_end)
        .read_to_end(&mut bytes)
        .expect("the pipe reads");
    bytes
}

#[test]
fn a_session_serves_an_exec_and_ends_on_a_stop() {
    let Some(server) = Server::start("fcage-session-exec", &[]) else {
        return;
    };
    let mut client = server.connect();

    let (events, hello) = client.call(&json!({"id": 1, "method": "hello"}));
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(
        hello["result"],
        json!({"protocol": 1, "fcage": env!("CARGO_PKG_VERSION")})
    );

    // The command's two outputs go to the client's own pipe, which the
    // command writes directly: nothing is relayed.
    let (read_end, write_end) = pipe();
    let request = json!({"id": 2, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "echo out; echo err >&2; exit 3"],
        "stdout": "passed",
        "stderr": "passed",
    }});
    client.send_with(&request, &[write_end.as_fd(), write_end.as_fd()]);
    drop(write_end);
    let (events, response) = client.response(2);
    assert_eq!(kinds(&events), ["started"], "{events:?}");
    assert_eq!(events[0]["exec"], 2);
    assert!(events[0]["pid"].as_u64().is_some_and(|pid| pid > 1));
    let result = &response["result"];
    assert_eq!(result["code"], 3, "{response}");
    assert_eq!(result["shell-code"], 3);
    assert_eq!(result["timed-out"], false);
    assert!(result.get("signal").is_none(), "{result}");
    assert_eq!(read_all(read_end), b"out\nerr\n");

    let (_, stopped) = client.call(&json!({"id": 3, "method": "stop"}));
    assert_eq!(stopped["result"], json!({}), "{stopped}");
    assert_eq!(
        client.next(),
        None,
        "the connection closes once the session ends"
    );

    let socket = server.socket.clone();
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(kinds(&events), ["hello", "serving", "ended"], "{events:?}");
    assert_eq!(events[2]["reason"], "stop");
    assert_eq!(events[2]["shell-code"], 0);
    assert!(!socket.exists(), "the socket is removed");
}

/// An exec with a `terminal` runs on a pseudoterminal of the stated size,
/// whose primary its `started` hands the client, and the session keeps no copy
/// of it: the client's closing is the terminal's hangup.
#[test]
fn a_terminal_exec_runs_on_a_terminal_its_client_is_handed() {
    let Some(server) = Server::start("fcage-session-terminal", &[]) else {
        return;
    };
    let mut client = server.connect();

    // A stream passed beside the terminal asks for two things.
    let (_read_end, write_end) = pipe();
    client.send_with(
        &json!({"id": 1, "method": "exec", "params": {
            "command": "/bin/true", "terminal": {}, "stdout": "passed",
        }}),
        &[write_end.as_fd()],
    );
    let (events, refused) = client.response(1);
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(refused["error"]["code"], "invalid-params", "{refused}");

    client.send(&json!({"id": 2, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "stty size; read line; echo got:$line; exit 5"],
        "terminal": {"rows": 33, "cols": 77},
    }}));
    let (started, mut fds) = receive_with_fds(&client.stream);
    assert_eq!(started["event"], "started", "{started}");
    assert_eq!(started["exec"], 2);
    assert_eq!(fds.len(), 1, "the event carries the terminal's primary");
    let primary = fds.remove(0);
    let mut seen = String::new();
    assert!(
        pty::read_until(&primary, "33 77", Instant::now() + PATIENCE, &mut seen),
        "the command read another size: {seen}"
    );
    pty::send(&primary, "typed\n");
    assert!(
        pty::read_until(&primary, "got:typed", Instant::now() + PATIENCE, &mut seen),
        "the command read no line: {seen}"
    );
    let (events, response) = client.response(2);
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(response["result"]["code"], 5, "{response}");
    drop(primary);

    // The command leads the terminal's session, so the hangup reaches it,
    // which it would not while the session held a copy of the primary.
    client.send(&json!({"id": 3, "method": "exec", "params": {
        "command": "/bin/sleep", "args": ["30"], "terminal": {},
    }}));
    let (started, fds) = receive_with_fds(&client.stream);
    assert_eq!(started["event"], "started", "{started}");
    assert_eq!(fds.len(), 1);
    drop(fds);
    let (_, response) = client.response(3);
    assert_eq!(
        response["result"]["signal"],
        rustix::process::Signal::HUP.as_raw(),
        "{response}"
    );

    let (_, stopped) = client.call(&json!({"id": 4, "method": "stop"}));
    assert_eq!(stopped["result"], json!({}), "{stopped}");
    let (status, stderr, _) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn an_execs_settings_reach_the_command_in_either_spelling() {
    let Some(server) = Server::start("fcage-session-settings", &["--chdir", "/tmp"]) else {
        return;
    };
    let mut client = server.connect();
    // A value that is not UTF-8 travels as base64, a bare name is looked up
    // on PATH, the working directory is the session's unless the exec names
    // its own, and the input is the client's pipe.
    let (read_end, write_end) = pipe();
    let (input, feed) = pipe();
    rustix::io::write(&feed, b"fed\n").expect("the input is written");
    drop(feed);
    let script = r#"printf '%s|' "$A" "$1" "$(pwd)"; cat"#;
    let request = json!({"id": 1, "method": "exec", "params": {
        "command": "sh",
        "path-lookup": true,
        "args": ["-c", script, "sh", {"base64": "/w=="}],
        "env": [["A", "first"], ["A", {"base64": "3q2+7w=="}]],
        "stdin": "passed",
        "stdout": "passed",
    }});
    client.send_with(&request, &[input.as_fd(), write_end.as_fd()]);
    drop((input, write_end));
    let (_, response) = client.response(1);
    assert_eq!(response["result"]["code"], 0, "{response}");
    assert_eq!(read_all(read_end), b"\xde\xad\xbe\xef|\xff|/tmp|fed\n");

    let (read_end, write_end) = pipe();
    let request = json!({"id": 2, "method": "exec", "params": {
        "command": "/bin/pwd", "cwd": "/", "stdout": "passed",
    }});
    client.send_with(&request, &[write_end.as_fd()]);
    drop(write_end);
    let (_, response) = client.response(2);
    assert_eq!(response["result"]["code"], 0, "{response}");
    assert_eq!(read_all(read_end), b"/\n");
}

#[test]
fn requests_the_session_cannot_serve_are_answered_with_errors() {
    let Some(server) = Server::start("fcage-session-errors", &[]) else {
        return;
    };
    let mut client = server.connect();
    let code = |response: &Value| response["error"]["code"].as_str().map(str::to_string);

    client.stream.write_all(b"not json\n").expect("sent");
    let parse = client.next().expect("an answer");
    assert_eq!(code(&parse).as_deref(), Some("parse"), "{parse}");
    assert_eq!(parse["id"], Value::Null);

    for (request, expected) in [
        (json!({"method": "hello"}), "invalid-request"),
        (
            json!({"id": 1, "method": "hello", "extra": 1}),
            "invalid-request",
        ),
        (json!({"id": 2, "method": "teleport"}), "method-not-found"),
        (
            json!({"id": 3, "method": "hello", "params": {"a": 1}}),
            "invalid-params",
        ),
        (
            json!({"id": 4, "method": "exec", "params": {"command": "/bin/true", "colour": 1}}),
            "invalid-params",
        ),
        (
            json!({"id": 5, "method": "exec", "params": {"command": "/bin/true", "stdout": "passed"}}),
            "invalid-params",
        ),
        (
            json!({"id": 6, "method": "exec", "params": {"command": "/bin/true", "timeout": -1}}),
            "invalid-params",
        ),
    ] {
        client.send(&request);
        let answer = client.next().expect("an answer");
        assert_eq!(
            code(&answer).as_deref(),
            Some(expected),
            "{request}: {answer}"
        );
        assert!(answer["error"]["text"].is_string(), "{answer}");
    }

    // A command that does not exist fails as a launch fails, typed.
    let (_, missing) =
        client.call(&json!({"id": 7, "method": "exec", "params": {"command": "/no/such/command"}}));
    let error = &missing["error"];
    assert_eq!(error["code"], "setup", "{missing}");
    assert_eq!(error["step"], "exec");
    assert_eq!(error["errno"], "ENOENT");
    assert_eq!(error["shell-code"], 127);

    // A file is refused as a stream: the command could reopen it with more
    // access than the descriptor carries.
    let file = File::open("/etc/hostname")
        .or_else(|_| File::open("/etc/passwd"))
        .expect("a file");
    let request =
        json!({"id": 8, "method": "exec", "params": {"command": "/bin/true", "stdin": "passed"}});
    client.send_with(&request, &[file.as_fd()]);
    let (_, refused) = client.response(8);
    assert_eq!(refused["error"]["code"], "stream-refused", "{refused}");
    assert_eq!(refused["error"]["stream"], "stdin");

    // One exec at a time on a connection.
    let (read_end, write_end) = pipe();
    let request =
        json!({"id": 9, "method": "exec", "params": {"command": "/bin/cat", "stdin": "passed"}});
    client.send_with(&request, &[read_end.as_fd()]);
    drop(read_end);
    let started = client.next().expect("the exec starts");
    assert_eq!(started["event"], "started", "{started}");
    let (_, busy) =
        client.call(&json!({"id": 10, "method": "exec", "params": {"command": "/bin/true"}}));
    assert_eq!(busy["error"]["code"], "busy", "{busy}");
    drop(write_end);
    let (_, done) = client.response(9);
    assert_eq!(done["result"]["code"], 0, "{done}");
}

#[test]
fn a_signal_reaches_the_connections_exec() {
    let Some(server) = Server::start("fcage-session-exec-signal", &[]) else {
        return;
    };
    let mut client = server.connect();
    let (read_end, write_end) = pipe();
    let request = json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "trap 'kill $!; exit 3' INT; echo ready; sleep 30 & wait $!"],
        "stdout": "passed",
    }});
    client.send_with(&request, &[write_end.as_fd()]);
    drop(write_end);
    // Once the shell has said so, its trap is set.
    assert!(
        common::readable_by(&read_end, std::time::Instant::now() + PATIENCE),
        "the command never said it was ready"
    );

    // A signal names the exec it is for, by the request that started it, and
    // a signal by a number the kernel names.
    let signal = |id: u64, exec: u64, number: i32| json!({"id": id, "method": "signal", "params": {"exec": exec, "signal": number}});
    let (_, other) = client.call(&signal(2, 7, 2));
    assert_eq!(other["error"]["code"], "no-such-exec", "{other}");
    let (_, unnamed) = client.call(&signal(3, 1, 40));
    assert_eq!(unnamed["error"]["code"], "invalid-params", "{unnamed}");
    let (_, sent) = client.call(&signal(4, 1, 2));
    assert_eq!(sent["result"], json!({}), "{sent}");
    let (_, ended) = client.response(1);
    assert_eq!(ended["result"]["code"], 3, "{ended}");
    assert_eq!(read_all(read_end), b"ready\n");

    // Once it has ended, the exec is no longer the connection's.
    let (_, late) = client.call(&signal(5, 1, 2));
    assert_eq!(late["error"]["code"], "no-such-exec", "{late}");
}

#[test]
fn two_connections_run_their_execs_at_once() {
    let Some(server) = Server::start("fcage-session-concurrent", &[]) else {
        return;
    };
    // The first waits for a line the test holds back, and the second runs
    // and ends meanwhile.
    let mut first = server.connect();
    let (input, feed) = pipe();
    let (output, write_end) = pipe();
    let request = json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh", "args": ["-c", "read line; echo \"got $line\""],
        "stdin": "passed", "stdout": "passed",
    }});
    first.send_with(&request, &[input.as_fd(), write_end.as_fd()]);
    drop((input, write_end));
    assert_eq!(first.next().expect("started")["event"], "started");

    let mut second = server.connect();
    let (_, response) =
        second.call(&json!({"id": 1, "method": "exec", "params": {"command": "/bin/true"}}));
    assert_eq!(response["result"]["code"], 0, "{response}");

    rustix::io::write(&feed, b"late\n").expect("the line is written");
    drop(feed);
    let (_, response) = first.response(1);
    assert_eq!(response["result"]["code"], 0, "{response}");
    assert_eq!(read_all(output), b"got late\n");
}

#[test]
fn a_closed_connection_ends_its_exec() {
    let Some(server) = Server::start("fcage-session-closed", &[]) else {
        return;
    };
    let mut client = server.connect();
    client.send(
        &json!({"id": 1, "method": "exec", "params": {"command": "/bin/sleep", "args": ["1000"]}}),
    );
    let started = client.next().expect("started");
    let pid = started["pid"].as_u64().expect("a pid") as u32;
    assert!(ferroday_cage_testkit::process::process_exists(pid));
    drop(client);
    assert!(
        ferroday_cage_testkit::process::wait_gone(pid, PATIENCE),
        "the exec ends with its connection"
    );
    // The session goes on serving.
    let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
}

#[test]
fn a_client_that_stops_reading_loses_its_connection_and_costs_the_session_nothing() {
    let Some(server) = Server::start("fcage-session-unread", &[]) else {
        return;
    };
    // One client that reads, connected throughout, so what is compared is the
    // server's own as it serves.
    let mut reading = server.connect();
    let (_, hello) = reading.call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
    let base = server.holds();

    // More of them than the session serves at once, each holding its end of
    // the connection open and reading nothing: what the server held of each,
    // and its place, is given back all the same.
    let mut unread = Vec::new();
    for _ in 0..100 {
        let mut client = server.connect();
        client.flood();
        unread.push(client);
    }
    server.settles_to(base, "with every client that stopped reading still there");
    let (_, hello) = reading.call(&json!({"id": 2, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");

    // What was written before the end is what the client was owed first, whole
    // and in order, and then the end: no answer in the middle is missing.
    for client in &mut unread {
        let mut answers = 0;
        let mut line = String::new();
        while matches!(client.reader.read_line(&mut line), Ok(read) if read > 0) {
            if !line.ends_with('\n') {
                break;
            }
            let answer: Value = serde_json::from_str(&line).expect("each message is JSON");
            assert_eq!(answer["result"]["protocol"], 1, "{answer}");
            answers += 1;
            line.clear();
        }
        assert!(answers > 0, "the client was answered before it was cut off");
    }

    // And an exec such a client was running ends with its connection.
    let mut client = server.connect();
    client.send(
        &json!({"id": 1, "method": "exec", "params": {"command": "/bin/sleep", "args": ["1000"]}}),
    );
    let started = client.next().expect("started");
    let pid = started["pid"].as_u64().expect("a pid") as u32;
    client.flood();
    assert!(
        ferroday_cage_testkit::process::wait_gone(pid, PATIENCE),
        "the exec ends with its connection"
    );
    server.settles_to(base, "with its exec ended");
}

/// How many requests [`send_unread`] sends: fewer than the messages the session
/// holds for a client that has not read them.
const UNREAD: u64 = 250;

/// Sends [`UNREAD`] requests, whose answers come to more than the socket holds,
/// each quoting the method it names, and fewer than the session holds besides.
/// The session's writer is then waiting for the client to read.
fn send_unread(client: &mut Client) {
    let method = "m".repeat(2048);
    for id in 0..UNREAD {
        client.send(&json!({"id": id, "method": method}));
    }
}

#[test]
fn a_client_that_shuts_its_sending_side_is_answered_however_late_it_reads() {
    let Some(server) = Server::start("fcage-session-half-closed", &[]) else {
        return;
    };
    let mut reading = server.connect();
    reading.call(&json!({"id": 1, "method": "hello"}));
    let base = server.holds();

    let mut client = server.connect();
    send_unread(&mut client);
    client
        .stream
        .shutdown(std::net::Shutdown::Write)
        .expect("the client's side shuts");
    // The session goes on serving meanwhile.
    let (_, done) =
        reading.call(&json!({"id": 2, "method": "exec", "params": {"command": "/bin/true"}}));
    assert_eq!(done["result"]["code"], 0, "{done}");
    for id in 0..UNREAD {
        let (_, answer) = client.response(id);
        assert_eq!(answer["error"]["code"], "method-not-found", "{answer}");
    }
    assert_eq!(
        client.next(),
        None,
        "the connection ends once it is answered"
    );
    server.settles_to(base, "with every request of the client's answered");

    // One that goes without reading is not waited on either.
    let mut client = server.connect();
    send_unread(&mut client);
    client
        .stream
        .shutdown(std::net::Shutdown::Write)
        .expect("the client's side shuts");
    drop(client);
    server.settles_to(base, "with the client gone");
}

#[test]
fn a_client_that_breaks_the_protocol_and_does_not_read_is_not_waited_on() {
    let Some(server) = Server::start("fcage-session-broken", &[]) else {
        return;
    };
    let mut reading = server.connect();
    reading.call(&json!({"id": 1, "method": "hello"}));
    let base = server.holds();

    // Its answers fill the socket and wait in the session, and then a
    // descriptor arrives inside a message.
    let mut client = server.connect();
    send_unread(&mut client);
    client.stream.write_all(b"{\"id\": 1, ").expect("sent");
    let (_read_end, write_end) = pipe();
    send_fds(
        &client.stream,
        b"\"method\": \"hello\"}\n",
        &[write_end.as_fd()],
    );
    server.settles_to(base, "with the client still there");
}

#[test]
fn a_connection_past_the_bound_is_told_so_and_one_that_ends_gives_its_place_back() {
    const BOUND: usize = 69;
    let Some(mut server) = Server::start("fcage-session-bound", &[]) else {
        return;
    };
    let mut held: Vec<Client> = (0..BOUND)
        .map(|_| {
            let mut client = server.connect();
            let (_, hello) = client.call(&json!({"id": 1, "method": "hello"}));
            assert_eq!(hello["result"]["protocol"], 1, "{hello}");
            client
        })
        .collect();
    for _ in 0..3 {
        let mut past = server.connect();
        let refused = past.next().expect("an answer");
        assert_eq!(
            refused["error"]["code"], "too-many-connections",
            "{refused}"
        );
        assert_eq!(refused["id"], Value::Null);
        assert_eq!(past.next(), None, "the connection is closed");
    }
    let output = common::run_bounded(
        client(&server, &["/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("69 connections at once"), "{stderr}");
    let warning = server.wait_for("warning");
    assert!(
        warning["text"]
            .as_str()
            .is_some_and(|text| text.contains("69 served at once")),
        "{warning}"
    );

    // A client that leaves gives its place to the next.
    drop(held.pop());
    let mut taken = None;
    common::wait::until(PATIENCE, "no place was given back", || {
        let mut client = server.connect();
        let _ = client
            .stream
            .write_all(b"{\"id\":1,\"method\":\"hello\"}\n");
        let answer = client.next().expect("an answer");
        taken = (answer["result"]["protocol"] == 1).then_some(client);
        taken.is_some()
    });
    let mut taken = taken.expect("the client that was served");
    taken.call(&json!({"id": 2, "method": "hello"}));

    server.signal(rustix::process::Signal::TERM);
    drop(held);
    let (_, stderr, events) = server.finish();
    let warnings = kinds(&events)
        .into_iter()
        .filter(|kind| *kind == "warning")
        .count();
    assert!(
        warnings <= 2,
        "each run of refusals is reported once: {events:?} {stderr}"
    );
}

#[test]
fn a_client_that_sends_without_end_does_not_hold_up_the_others() {
    let Some(server) = Server::start("fcage-session-endless", &[]) else {
        return;
    };
    // Blank lines, which the session skips: nothing answers them, so nothing
    // bounds them but how fast they are served.
    let endless = server.connect();
    endless
        .stream
        .set_write_timeout(Some(PATIENCE))
        .expect("a write timeout");
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let sender = scope.spawn(|| {
            let lines = [b'\n'; 64 << 10];
            let mut stream = &endless.stream;
            while !done.load(Ordering::Relaxed) {
                if stream.write_all(&lines).is_err() {
                    return;
                }
            }
        });
        let mut client = server.connect();
        let answered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.call(&json!({"id": 1, "method": "exec", "params": {
                "command": "/bin/sleep", "args": ["1000"], "timeout": 0.2, "kill-after": 0.2,
            }}))
        }));
        done.store(true, Ordering::Relaxed);
        let _ = endless.stream.shutdown(std::net::Shutdown::Both);
        sender.join().expect("the sender ends");
        match answered {
            Ok((_, response)) => assert_eq!(response["result"]["timed-out"], true, "{response}"),
            Err(panicked) => std::panic::resume_unwind(panicked),
        }
    });
}

#[test]
fn a_server_out_of_descriptors_waits_for_one_rather_than_spin() {
    let Some(mut server) = Server::start("fcage-session-descriptors-out", &[]) else {
        return;
    };
    let pid = server.pid();
    // The limit is the lowest number no descriptor holds, so the server can
    // open none.
    let mut held: Vec<u64> = std::fs::read_dir(format!("/proc/{}/fd", pid.as_raw_nonzero()))
        .expect("the server's descriptors are readable")
        .map(|entry| {
            let name = entry.expect("a descriptor").file_name();
            name.to_str().expect("a number").parse().expect("a number")
        })
        .collect();
    held.sort_unstable();
    let lowest = (0..).find(|fd| !held.contains(fd));
    let resource = rustix::process::Resource::Nofile;
    let found = rustix::process::prlimit(
        Some(pid),
        resource,
        rustix::process::Rlimit {
            current: lowest,
            maximum: rustix::process::getrlimit(resource).maximum,
        },
    )
    .expect("the server's limit is set");

    let mut client = server.connect();
    client.send(&json!({"id": 1, "method": "hello"}));
    let warning = server.wait_for("warning");
    assert!(
        warning["text"]
            .as_str()
            .is_some_and(|text| text.contains("taking a connection")),
        "{warning}"
    );
    common::idle_over(
        pid.as_raw_nonzero().get() as u32,
        Duration::from_secs(1),
        30,
    );

    // With one to be had again, the connection that waited is served.
    rustix::process::prlimit(Some(pid), resource, found).expect("the server's limit is restored");
    let (_, hello) = client.response(1);
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
}

#[test]
fn a_connection_has_one_stop_waiting() {
    let Some(server) = Server::start("fcage-session-one-stop", &["--kill-after", "1"]) else {
        return;
    };
    // A command that ignores its termination holds the sandbox up for the
    // grace, and the stop with it.
    let mut running = server.connect();
    let (read_end, write_end) = pipe();
    let request = json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "trap '' TERM; echo ready; while :; do sleep 1; done"],
        "stdout": "passed",
    }});
    running.send_with(&request, &[write_end.as_fd()]);
    drop(write_end);
    assert!(
        common::readable_by(&read_end, Instant::now() + PATIENCE),
        "the command never said it was ready"
    );

    let mut stopping = server.connect();
    stopping.send(&json!({"id": 7, "method": "stop"}));
    let (_, again) = stopping.call(&json!({"id": 8, "method": "stop"}));
    assert_eq!(again["error"]["code"], "busy", "{again}");
    let (_, stopped) = stopping.response(7);
    assert_eq!(stopped["result"], json!({}), "{stopped}");
    assert_eq!(stopping.next(), None, "no further stop was held");
}

#[test]
fn a_stop_ends_the_execs_in_flight_and_answers_once_the_sandbox_has_ended() {
    let Some(server) = Server::start("fcage-session-stop", &[]) else {
        return;
    };
    let mut running = server.connect();
    running.send(
        &json!({"id": 1, "method": "exec", "params": {"command": "/bin/sleep", "args": ["1000"]}}),
    );
    assert_eq!(running.next().expect("started")["event"], "started");

    let mut stopping = server.connect();
    stopping.send(&json!({"id": 7, "method": "stop"}));
    // The sandbox's end sends SIGTERM to every process of it.
    let (_, ended) = running.response(1);
    assert_eq!(ended["result"]["signal"], 15, "{ended}");
    assert_eq!(ended["result"]["shell-code"], 143);
    let (_, stopped) = stopping.response(7);
    assert_eq!(stopped["result"], json!({}), "{stopped}");

    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_eq!(
        events.last().expect("an event")["reason"],
        "stop",
        "{events:?}"
    );
}

#[test]
fn the_sandboxs_own_end_ends_the_session() {
    let Some(server) = Server::start("fcage-session-sandbox-ended", &[]) else {
        return;
    };
    let mut client = server.connect();
    client.send(
        &json!({"id": 1, "method": "exec", "params": {"command": "/bin/sleep", "args": ["1000"]}}),
    );
    assert_eq!(client.next().expect("started")["event"], "started");

    let init = rustix::process::Pid::from_raw(server.init as i32).expect("a pid");
    rustix::process::kill_process(init, rustix::process::Signal::KILL).expect("the init is killed");
    let (_, ended) = client.response(1);
    assert_eq!(ended["result"]["signal"], 9, "{ended}");
    assert_eq!(
        client.next(),
        None,
        "the connection closes with the session"
    );

    let socket = server.socket.clone();
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(137), "{stderr}");
    let last = events.last().expect("an event");
    assert_eq!(last["event"], "ended", "{events:?}");
    assert_eq!(last["reason"], "sandbox-ended");
    assert_eq!(last["signal"], 9);
    assert!(
        last["text"]
            .as_str()
            .is_some_and(|text| text.contains("signal 9"))
    );
    assert!(!socket.exists(), "the socket is removed");
}

#[test]
fn a_signal_ends_the_session() {
    let Some(server) = Server::start("fcage-session-signal", &[]) else {
        return;
    };
    server.signal(rustix::process::Signal::TERM);
    let socket = server.socket.clone();
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    let last = events.last().expect("an event");
    assert_eq!(last["reason"], "signal", "{events:?}");
    assert_eq!(last["signal"], 15);
    assert!(!socket.exists(), "the socket is removed");
}

#[test]
fn an_exec_another_command_stops_fails_within_the_bound_and_a_signal_still_ends_the_session() {
    // Without the signal scope one command can stop another before its exec,
    // and the session starts every exec on the thread that reads its ending
    // signals. The start is bounded at ten seconds, after which the session
    // goes on.
    let Some(server) = Server::start("fcage-session-stopped-exec", &["--kill-after", "1"]) else {
        return;
    };
    let mut stopper = server.connect();
    stopper.send(&json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh", "args": ["-c", "while :; do kill -STOP -1; done"],
    }}));
    assert_eq!(stopper.next().expect("started")["event"], "started");
    let began = Instant::now();
    let mut held = server.connect();
    // Whether a round of the stopper's lands between an exec's fork and its
    // exec is the scheduler's to decide, so execs are asked for until one is
    // held there. One that got through has its answer, stopped later or not,
    // within its timeout and the kill after it, which a held one is far longer
    // than.
    let mut id = 0;
    loop {
        id += 1;
        assert!(id < 200, "no exec was stopped before its exec");
        held.send(&json!({"id": id, "method": "exec", "params": {
            "command": "/bin/true", "timeout": 0.2, "kill-after": 0.2,
        }}));
        if !common::readable_by(&held.stream, Instant::now() + Duration::from_secs(3)) {
            break;
        }
        held.response(id);
    }
    // Sent while the exec's start holds the session; acted on once it fails.
    server.signal(rustix::process::Signal::TERM);
    let (_, response) = held.response(id);
    assert_eq!(response["error"]["step"], "join-sandbox", "{response}");
    assert_eq!(response["error"]["errno"], "ETIMEDOUT", "{response}");
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    let last = events.last().expect("an event");
    assert_eq!(last["reason"], "signal", "{events:?}");
    assert!(began.elapsed() < PATIENCE, "{:?}", began.elapsed());
}

#[test]
fn the_end_of_the_input_it_watches_ends_the_session() {
    // The shell hands fcage its own standard input, a pipe the test holds the
    // writing end of, as descriptor 3, and gives fcage none.
    let mut feed = None;
    let started = Server::start_with(
        "fcage-session-until-closed",
        &["--serve-until-closed", "/dev/fd/3"],
        |args| {
            let mut script = format!("exec {fcage} --events /dev/stdout", fcage = fcage_path());
            for arg in args {
                script.push(' ');
                script.push_str(arg);
            }
            script.push_str(" 3<&0 </dev/null");
            let mut child = common::spawn_grouped(
                Command::new("/bin/sh")
                    .args(["-c", &script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
            );
            feed = child.stdin.take();
            child
        },
    );
    let Some(server) = started else {
        return;
    };
    let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
    drop(feed);
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_eq!(
        events.last().expect("an event")["reason"],
        "closed",
        "{events:?}"
    );
}

#[test]
fn an_input_that_never_runs_dry_holds_up_neither_a_request_nor_a_signal() {
    let Some(server) = Server::start(
        "fcage-session-endless-input",
        &["--serve-until-closed", "/dev/zero"],
    ) else {
        return;
    };
    let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
    let socket = server.socket.clone();
    server.signal(rustix::process::Signal::TERM);
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_eq!(
        events.last().expect("an event")["reason"],
        "signal",
        "{events:?}"
    );
    assert!(!socket.exists(), "the session left its socket behind");
}

#[test]
fn an_exec_past_its_timeout_reports_that_it_timed_out() {
    let Some(server) = Server::start("fcage-session-timeout", &[]) else {
        return;
    };
    let (_, response) = server
        .connect()
        .call(&json!({"id": 1, "method": "exec", "params": {
            "command": "/bin/sleep", "args": ["1000"], "timeout": 0.2, "kill-after": 0.2,
        }}));
    let result = &response["result"];
    assert_eq!(result["timed-out"], true, "{response}");
    assert_eq!(result["shell-code"], 124);
}

/// A command whose exit another process of the session holds: it starts a child
/// that traces it with `ptrace`, and exits, and the child lets go of the exit
/// only once it ends, long past any patience here.
const HOLDS_ITS_EXIT: &str = "\
import ctypes, os, time
libc = ctypes.CDLL(None)
traced, told = os.pipe()
go, say = os.pipe()
tracer = os.fork()
if tracer == 0:
    os.read(go, 1)
    os.write(told, b'1' if libc.ptrace(0x4206, os.getppid(), None, None) == 0 else b'0')
    for fd in range(3):
        os.close(fd)
    time.sleep(600)
    os._exit(0)
libc.prctl(0x59616d61, tracer, 0, 0, 0)
os.write(say, b'g')
print('traced' if os.read(traced, 1) == b'1' else 'untraced', flush=True)
os._exit(0)
";

/// The exit of a command the kernel holds for its tracer is bounded as any
/// other run of it is: by the exec's timeout, and by its connection's end.
#[test]
fn an_exec_whose_exit_a_tracer_holds_ends_at_its_timeout_and_with_its_connection() {
    if !common::require::USERNS.holds(
        python_runs_the_client(),
        "the host has no python3 with socket.send_fds, Python 3.9's, to trace a command with",
    ) {
        return;
    }
    let Some(server) = Server::start("fcage-session-held-exit", &[]) else {
        return;
    };
    let (read_end, write_end) = pipe();
    let mut client = server.connect();
    let held = json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh", "args": ["-c", "exec python3 -c \"$0\"", HOLDS_ITS_EXIT],
        "stdout": "passed", "timeout": 2, "kill-after": 0.2,
    }});
    client.send_with(&held, &[write_end.as_fd()]);
    drop(write_end);
    let (_, response) = client.response(1);
    assert_eq!(read_all(read_end), b"traced\n", "{response}");
    assert_eq!(response["result"]["timed-out"], true, "{response}");

    // One whose client goes leaves nothing the session waits for: its stage,
    // a child process of the server's, is collected.
    let stages = || {
        let pid = server.pid().as_raw_nonzero();
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .expect("the server's children are listed")
            .split_whitespace()
            .count()
    };
    let idle = stages();
    let (read_end, write_end) = pipe();
    let mut leaving = held;
    leaving["params"]
        .as_object_mut()
        .expect("the parameters are an object")
        .remove("timeout");
    client.send_with(&leaving, &[write_end.as_fd()]);
    drop(write_end);
    assert_eq!(read_all(read_end), b"traced\n");
    assert_eq!(stages(), idle + 1, "the exec is held");
    drop(client);
    assert!(
        common::wait::within(PATIENCE, || stages() == idle),
        "the session still waits for the exec of a client that has gone"
    );
}

/// The thread handing an exec's seccomp reports on waits for a report, for the
/// exec's end and for its connection's in one call, and so sleeps while none of
/// them comes. One that woke to look for them would sleep again after each
/// look.
#[test]
fn the_thread_handing_on_an_execs_reports_sleeps_while_nothing_comes() {
    if !common::require::seccomp() {
        return;
    }
    let Some(server) = Server::start(
        "fcage-session-quiet-reports",
        &["--seccomp-deny", "umask", "--seccomp-reports"],
    ) else {
        return;
    };
    let mut client = server.connect();
    let (read_end, write_end) = pipe();
    let quiet = json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh", "args": ["-c", "echo up; exec sleep 600"], "stdout": "passed",
    }});
    client.send_with(&quiet, &[write_end.as_fd()]);
    drop(write_end);
    let mut up = [0; 3];
    File::from(read_end)
        .read_exact(&mut up)
        .expect("the command says it is up");
    assert_eq!(&up, b"up\n");

    let pid = server.pid().as_raw_nonzero().get() as u32;
    let sleeps = || common::thread_sleeps(pid, "fcage-exec-reports");
    // The session starts the thread once the command is executing, which the
    // command can be ahead of.
    common::wait::until(PATIENCE, "no thread hands the exec's reports on", || {
        sleeps().is_some()
    });
    let sleeps = || sleeps().expect("the thread lasts as long as the exec");
    let before = sleeps();
    std::thread::sleep(Duration::from_secs(1));
    let slept = sleeps() - before;
    // One where the first sample found the thread on its way into its wait.
    assert!(
        slept <= 1,
        "the thread woke {slept} times in a second with nothing to hand on"
    );
}

#[test]
fn a_process_an_exec_left_behind_does_not_hold_its_answer_by_reporting() {
    // Each process makes a call the filter refuses over and over, the shell's
    // own `umask`, so a report is always waiting. The answer comes past the
    // time the last reports have all the same, with a warning that a process
    // runs on.
    if !common::require::seccomp() {
        return;
    }
    let Some(server) = Server::start(
        "fcage-session-lingering",
        &["--seccomp-deny", "umask", "--seccomp-reports"],
    ) else {
        return;
    };
    let mut client = server.connect();
    let began = Instant::now();
    let (events, response) = client.call(&json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "for n in 1 2; do while :; do umask 022; done & done; exit 5"],
    }}));
    assert_eq!(response["result"]["code"], 5, "{response}");
    assert!(
        began.elapsed() < Duration::from_secs(15),
        "answered after {:?}",
        began.elapsed()
    );
    assert!(
        kinds(&events).contains(&"seccomp"),
        "the process never reported: {:?}",
        kinds(&events)
    );
    assert!(
        events.iter().any(|event| event["event"] == "warning"
            && event["text"]
                .as_str()
                .is_some_and(|text| text.contains("left behind still runs"))),
        "{:?}",
        kinds(&events)
    );
}

#[test]
fn descriptors_inside_a_message_close_the_connection() {
    let Some(server) = Server::start("fcage-session-descriptors", &[]) else {
        return;
    };
    let mut client = server.connect();
    // The message's first part goes alone, and a descriptor comes with its
    // second: not with the message's first byte.
    client.stream.write_all(br#"{"id": 1, "#).expect("sent");
    std::thread::sleep(Duration::from_millis(50));
    let (_read_end, write_end) = pipe();
    send_fds(
        &client.stream,
        b"\"method\": \"hello\"}\n",
        &[write_end.as_fd()],
    );
    let refused = client.next().expect("an answer");
    assert_eq!(refused["error"]["code"], "protocol", "{refused}");
    assert_eq!(client.next(), None, "the connection is closed");
}

/// A socket whose server was killed stops no later session at its path, and one
/// whose server lives does, and goes on serving.
#[test]
fn a_dead_socket_is_replaced_and_a_live_one_is_refused() {
    let Some(mut server) = Server::start("fcage-session-dead", &[]) else {
        return;
    };
    let serve = || {
        let mut command = Command::new(fcage_path());
        command
            .args(["--host-rootfs", "--serve"])
            .arg(&server.socket)
            .args(["--serve-until-closed", "/dev/null"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        common::run_bounded(&mut command, PATIENCE)
    };
    let refused = serve();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("the path exists"), "{stderr}");
    let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");

    let mut child = server.run.child.take().expect("the server runs");
    child.kill().expect("the server is killed");
    child.wait().expect("the server is reaped");
    assert!(server.socket.exists(), "a killed server removes nothing");

    // A replacement is made under a lock on the directory. While another
    // program holds it nothing is replaced, and one that lets go of it in time
    // is waited for.
    let lock = File::open(server.socket.parent().expect("a directory")).expect("it opens");
    lock.lock().expect("the directory is locked");
    let refused = serve();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("the path exists"), "{stderr}");
    let releasing = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(lock);
    });
    let replaced = serve();
    releasing.join().expect("the lock is released");
    let stderr = String::from_utf8_lossy(&replaced.stderr);
    assert_eq!(replaced.status.code(), Some(0), "{stderr}");
    assert!(!server.socket.exists(), "the session removes its own");
}

#[test]
fn an_unsafe_directory_and_an_existing_path_are_refused() {
    let directory = socket_directory("fcage-session-placement");
    common::set_mode(&directory, 0o777);
    let socket = directory.join("s.sock");
    let output = common::run_bounded(
        Command::new(fcage_path())
            .args(["--host-rootfs", "--serve"])
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(
        stderr.contains("writable by its group or by others"),
        "{stderr}"
    );
    assert!(!socket.exists(), "nothing is left behind");

    common::set_mode(&directory, 0o700);
    std::fs::write(&socket, b"").expect("something holds the path");
    let output = common::run_bounded(
        Command::new(fcage_path())
            .args(["--host-rootfs", "--serve"])
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("the path exists"), "{stderr}");
    assert!(socket.is_file(), "what held the path is left as it was");
}

#[test]
fn a_profile_that_states_what_a_session_does_not_take_is_a_usage_error() {
    let directory = socket_directory("fcage-session-profile");
    let profile = directory.join("profile.toml");
    let socket = directory.join("s.sock");
    for (stated, named) in [
        ("pid-namespace = false", "pid-namespace = false"),
        ("command = \"/bin/true\"", "command"),
        ("args = [\"--verbose\"]", "args"),
        ("stdin = \"null\"", "stdin"),
        ("stdout = \"null\"", "stdout"),
        ("stderr = \"null\"", "stderr"),
    ] {
        std::fs::write(&profile, format!("host-rootfs = true\n{stated}\n"))
            .expect("the profile is written");
        let output = common::run_bounded(
            Command::new(fcage_path())
                .arg("--serve")
                .arg(&socket)
                .arg("--profile")
                .arg(&profile)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            PATIENCE,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stated}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "--serve cannot be used with a profile that sets {named}: "
            )),
            "{stated}: {stderr}"
        );
        assert!(!stderr.contains("serving"), "{stated}: {stderr}");
        assert!(!socket.exists(), "{stated}: a socket was left behind");
    }

    // The flag that takes the profile's setting back lets the session serve.
    std::fs::write(&profile, "host-rootfs = true\npid-namespace = false\n")
        .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    if let Some(server) = Server::start_with(
        "fcage-session-own-pid",
        &["--profile", profile, "--pid-ns"],
        |args| {
            let args: Vec<&str> = args
                .iter()
                .copied()
                .filter(|arg| *arg != "--host-rootfs")
                .collect();
            spawn(&args)
        },
    ) {
        let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
        assert_eq!(hello["result"]["protocol"], 1, "{hello}");
    }
}

/// Set inside the sandbox to make [`probe_session_peer`] connect rather than
/// return: the socket's path there.
const PROBE: &str = "FCAGE_TEST_SESSION_PEER";

/// Inside the sandbox: connects to the session's socket, asks it `hello`, and
/// reports what came back, or `closed`.
#[test]
fn probe_session_peer() {
    let Some(path) = probe::asked(PROBE) else {
        return;
    };
    let mut stream = UnixStream::connect(Path::new(&path)).expect("the probe connects");
    stream
        .set_read_timeout(Some(PATIENCE))
        .expect("a read timeout");
    let _ = stream.write_all(b"{\"id\": 1, \"method\": \"hello\"}\n");
    let mut answer = String::new();
    let _ = BufReader::new(&stream).read_line(&mut answer);
    match answer.trim() {
        "" => probe::report("answer", "closed"),
        answer => probe::report("answer", answer),
    }
    probe::done();
}

#[test]
fn a_peer_inside_a_sandbox_is_refused() {
    let Some(mut server) = Server::start("fcage-session-peer", &[]) else {
        return;
    };
    let answer = answer_inside_a_sandbox(&server.socket);
    assert_eq!(answer["error"]["code"], "peer-refused", "{answer}");
    let warning = server.wait_for("warning");
    assert!(
        warning["text"]
            .as_str()
            .is_some_and(|text| text.contains("refused a connection")),
        "{warning}"
    );
    // A client of the caller's own is served all the same.
    let (_, hello) = server.connect().call(&json!({"id": 1, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
}

/// What a process inside a sandbox is answered at `socket`, by
/// [`probe_session_peer`].
///
/// The socket's directory is bound into that sandbox, whose Landlock rules are
/// lifted so its command can reach the socket at all: the peer check is all
/// that is left to refuse it.
pub(super) fn answer_inside_a_sandbox(socket: &Path) -> Value {
    let directory = socket.parent().expect("a directory");
    let name = socket.file_name().expect("the socket's name");
    let mut command = Command::new(fcage_path());
    command
        .args(["--host-rootfs", "--no-landlock-resolve-unix", "--bind"])
        .arg(directory)
        .arg("/tmp/s");
    let test = common::test_name!(probe_session_peer);
    let asked = Path::new("/tmp/s").join(name);
    common::probing(&mut command, &test, PROBE, asked)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = common::run_bounded(&mut command, PATIENCE);
    let answered = probe::outcomes_of(&output, "a peer inside a sandbox");
    serde_json::from_str(answered.get("answer")).expect("the refusal is JSON")
}

// ---------------------------------------------------------------------------
// The shell client, `fcage --exec`
// ---------------------------------------------------------------------------

/// `fcage --exec` on `server`'s socket with `args`, the command among them.
fn client(server: &Server, args: &[&str]) -> Command {
    let mut command = Command::new(fcage_path());
    command.arg("--exec").arg(&server.socket).args(args);
    command
}

/// `fcage --exec --terminal` on `server`'s socket, running `command` on a
/// terminal of its own, with a pseudoterminal of the test's as the client's
/// terminal, sized `rows` by `cols`.
fn client_on_a_terminal(
    server: &Server,
    command: &[&str],
    rows: u16,
    cols: u16,
) -> terminal::Session {
    let mut args = vec!["--terminal", "--"];
    args.extend(command);
    terminal::Session::of(&mut client(server, &args), pty::winsize(rows, cols))
}

/// A shell in the session's sandbox, driven from the client's terminal as a
/// user drives one: the terminal starts at the client's size and follows it,
/// a typed `^C` reaches the command the shell runs and not the client, and
/// the client exits as the shell did with its own terminal restored.
#[test]
fn a_client_on_a_terminal_relays_its_own_to_the_commands() {
    let Some(server) = Server::start("fcage-session-client-terminal", &[]) else {
        return;
    };
    let mut session = client_on_a_terminal(&server, &["/bin/sh"], 30, 100);
    let before = session.cooked();

    session.await_sandbox("relayed");
    assert!(
        pty::is_raw(&session.settings()),
        "the client's terminal is raw while it relays"
    );
    session.send("stty size\n");
    let seen = session.read_until("30 100", 5);
    assert!(seen.contains("30 100"), "{seen}");

    session.resize(45, 132);
    session.signal(rustix::process::Signal::WINCH);
    // The client sets the size on the primary it was handed; asking again is
    // what proves it landed.
    let mut resized = false;
    for _ in 0..50 {
        session.send("stty size\n");
        if session.read_until("45 132", 1).contains("45 132") {
            resized = true;
            break;
        }
    }
    assert!(
        resized,
        "the command's terminal was not resized: {}",
        session.read_until("", 0)
    );

    // In raw mode the interrupt character is a byte of the command's
    // terminal, whose line discipline interrupts what runs in its foreground.
    // The marker is printed by the process that then becomes the sleep, so it
    // is in the foreground by the time the marker is read: an interrupt that
    // arrived while the shell was still starting its command would be the
    // shell's to handle.
    session.send("sh -c 'echo sleeping-$((20 + 2)); exec sleep 30'\n");
    let seen = session.read_until("sleeping-22", 5);
    assert!(seen.contains("sleeping-22"), "{seen}");
    session.send("\x03");
    session.await_sandbox("after-the-interrupt");

    session.send("exit 7\n");
    let status = session.finish();
    assert_eq!(status.code(), Some(7), "{status}");
    pty::assert_restored(&before, &session.settings());

    let mut stop = server.connect();
    let (_, stopped) = stop.call(&json!({"id": 1, "method": "stop"}));
    assert_eq!(stopped["result"], json!({}), "{stopped}");
    let (status, stderr, _) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

/// The client's terminal is its own to restore: a server that is killed takes
/// the command with it, and the client restores its terminal and says the
/// session went.
#[test]
fn a_client_on_a_terminal_restores_it_when_its_server_is_killed() {
    let Some(server) = Server::start("fcage-session-client-terminal-killed", &[]) else {
        return;
    };
    let mut session = client_on_a_terminal(&server, &["/bin/sh"], 24, 80);
    let before = session.cooked();
    session.await_sandbox("relayed");
    assert!(pty::is_raw(&session.settings()));

    server.signal(rustix::process::Signal::KILL);
    let status = session.finish();
    assert_eq!(status.code(), Some(125), "{status}");
    pty::assert_restored(&before, &session.settings());
    let seen = session.read_until("before the command ended", 5);
    assert!(
        seen.contains("the session closed the connection before the command ended"),
        "{seen}"
    );
    let (status, _, _) = server.finish();
    assert!(!status.success(), "{status}");
}

/// A signal sent to the client from outside is forwarded to the command, as
/// it is without a terminal, and the client exits as the command ended.
#[test]
fn a_signal_sent_to_a_client_on_a_terminal_reaches_the_command() {
    let Some(server) = Server::start("fcage-session-client-terminal-signal", &[]) else {
        return;
    };
    let mut session = client_on_a_terminal(
        &server,
        &["/bin/sh", "-c", "echo ready-$((20 + 2)); exec sleep 30"],
        24,
        80,
    );
    let before = session.cooked();
    let seen = session.read_until("ready-22", 5);
    assert!(seen.contains("ready-22"), "{seen}");

    session.signal(rustix::process::Signal::TERM);
    let status = session.finish();
    assert_eq!(
        status.code(),
        Some(128 + rustix::process::Signal::TERM.as_raw()),
        "{status}"
    );
    pty::assert_restored(&before, &session.settings());
    server.signal(rustix::process::Signal::TERM);
    let (status, stderr, _) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

/// A command on a terminal that ignores the signal it is asked to end with is
/// killed by a second one, as a launch's is. Two that differ, since the kernel
/// keeps one pending of a kind.
#[test]
fn a_second_signal_to_a_client_on_a_terminal_kills_the_command() {
    let Some(server) = Server::start("fcage-session-client-terminal-kill", &[]) else {
        return;
    };
    let mut session = client_on_a_terminal(
        &server,
        &[
            "/bin/sh",
            "-c",
            "trap '' INT TERM HUP QUIT; echo ready-$((20 + 2)); while :; do sleep 1; done",
        ],
        24,
        80,
    );
    let before = session.settings();
    let seen = session.read_until("ready-22", 5);
    assert!(seen.contains("ready-22"), "{seen}");
    session.signal(rustix::process::Signal::TERM);
    session.signal(rustix::process::Signal::HUP);
    let status = session.finish();
    assert_eq!(
        status.code(),
        Some(128 + rustix::process::Signal::KILL.as_raw()),
        "{status}"
    );
    pty::assert_restored(&before, &session.settings());
}

/// From a script, where the client's input is no terminal, the command still
/// runs on a terminal of its own, at the default size, and the client relays
/// bytes and exits as the command did. The command has ended by the time the
/// client could relay anything, and what it wrote is delivered all the same.
#[test]
fn a_client_on_a_terminal_from_a_script_relays_bytes_and_exits_as_the_command_did() {
    let Some(server) = Server::start("fcage-session-client-terminal-script", &[]) else {
        return;
    };
    // Many times over, since which the client reads first, the command's end
    // or its terminal, is a race the command usually wins.
    for _ in 0..20 {
        let output = common::run_bounded(
            client(
                &server,
                &[
                    "--events",
                    "/dev/stderr",
                    "--terminal",
                    "--",
                    "/bin/sh",
                    "-c",
                    "stty size; test -t 0 && echo on-a-terminal; exit 3",
                ],
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
            PATIENCE,
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{stdout}\n{stderr}");
        assert!(stdout.contains("24 80"), "{stdout}");
        assert!(stdout.contains("on-a-terminal"), "{stdout}");
        let events = common::events_of(&stderr);
        assert_eq!(kinds(&events), ["hello", "started", "exited"], "{stderr}");
        assert_eq!(events[2]["code"], 3, "{stderr}");
    }
    server.signal(rustix::process::Signal::TERM);
    let (status, stderr, _) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
fn a_client_runs_a_command_on_its_own_streams_and_exits_as_it_did() {
    // The directory's name makes the socket's path longer than a socket's
    // address holds, wherever the scratch directory is, so the client reaches
    // it through a descriptor of its directory, as the server binds it.
    let Some(server) = Server::start(
        "fcage-session-client-reaches-a-socket-past-the-length-a-unix-socket-address-holds",
        &[],
    ) else {
        return;
    };
    assert!(server.socket.as_os_str().len() > 108, "{:?}", server.socket);

    let mut command = client(
        &server,
        &["--", "/bin/sh", "-c", "wc -l; echo err >&2; exit 3"],
    );
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = common::spawn_grouped(&mut command);
    child
        .stdin
        .as_mut()
        .expect("the input is piped")
        .write_all(b"a\nb\n")
        .expect("the input is written");
    let output = common::finish_bounded(child, PATIENCE);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(output.stdout, b"2\n");
    assert_eq!(output.stderr, b"err\n", "nothing of fcage's own");

    // A command a signal ends is reported as a shell reports one.
    let output = common::run_bounded(
        client(&server, &["/bin/sh", "-c", "kill -TERM $$"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(128 + 15), "{output:?}");

    // And one its timeout ends as `timeout` reports one.
    let output = common::run_bounded(
        client(&server, &["--timeout", "0.2", "/bin/sleep", "30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(124), "{output:?}");
}

#[test]
fn a_client_relays_a_file_and_leaves_what_the_command_did_not_read() {
    let Some(server) = Server::start("fcage-session-client-files", &[]) else {
        return;
    };
    let directory = server.socket.parent().expect("a directory").to_path_buf();
    std::fs::write(directory.join("in"), "x\ny\nz\n").expect("the input is written");
    let mut input = File::open(directory.join("in")).expect("the input opens");
    let output_file = File::create(directory.join("out")).expect("the output opens");
    let output = common::run_bounded(
        client(&server, &["/bin/sh", "-c", "read line; echo \"got $line\""])
            .stdin(input.try_clone().expect("the input clones"))
            .stdout(output_file)
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(directory.join("out")).expect("the output reads"),
        "got x\n"
    );
    // The input's offset is shared, and stands where the command stopped.
    let mut rest = String::new();
    input.read_to_string(&mut rest).expect("the rest reads");
    assert_eq!(rest, "y\nz\n");
}

#[test]
fn a_client_forwards_an_interrupt_and_its_end_ends_the_command() {
    let Some(server) = Server::start("fcage-session-client-signals", &[]) else {
        return;
    };
    // An interrupt from the client's terminal reaches its whole process group,
    // the client, which forwards it, among it.
    let mut child = common::spawn_grouped(
        client(
            &server,
            &[
                "/bin/sh",
                "-c",
                "trap 'kill $!; exit 5' INT; echo ready; sleep 30 & wait $!",
            ],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped()),
    );
    let mut ready = String::new();
    BufReader::new(child.stdout.as_mut().expect("the output is piped"))
        .read_line(&mut ready)
        .expect("the command says it is ready");
    assert_eq!(ready, "ready\n");
    let group = common::pid_of(&child);
    rustix::process::kill_process_group(group, rustix::process::Signal::INT)
        .expect("the group is interrupted");
    let output = common::finish_bounded(child, PATIENCE);
    assert_eq!(output.status.code(), Some(5), "{output:?}");

    // Each interrupt is forwarded, however many came before it: none of them
    // is the client's to take for a request to end the command.
    let mut child = common::spawn_grouped(
        client(
            &server,
            &[
                "/bin/sh",
                "-c",
                "n=0; trap 'n=$((n+1)); echo $n; [ $n = 3 ] && exit 6' INT; echo $n; \
                 while :; do sleep 0.05; done",
            ],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped()),
    );
    let pid = common::pid_of(&child);
    let mut said = BufReader::new(child.stdout.take().expect("the output is piped")).lines();
    for count in 0..3 {
        let line = said.next().expect("the command counts").expect("text");
        assert_eq!(line, count.to_string());
        rustix::process::kill_process(pid, rustix::process::Signal::INT)
            .expect("the client is interrupted");
    }
    let output = common::finish_bounded(child, PATIENCE);
    assert_eq!(output.status.code(), Some(6), "{output:?}");

    // A client that dies takes its command with it: the session ends the
    // exec whose connection closed.
    let mut child = common::spawn_grouped(
        client(
            &server,
            &["/bin/sh", "-c", "echo $$ > /tmp/held; exec sleep 86399"],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null()),
    );
    let mut probe = server.connect();
    let (_, held) = probe.call(&json!({"id": 1, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "for i in $(seq 600); do [ -s /tmp/held ] && exit 0; sleep 0.05; done; exit 1"],
    }}));
    assert_eq!(
        held["result"]["code"], 0,
        "the command never started: {held}"
    );
    child.kill().expect("the client is killed");
    child.wait().expect("the client is collected");
    let (_, gone) = probe.call(&json!({"id": 2, "method": "exec", "params": {
        "command": "/bin/sh",
        "args": ["-c", "pid=$(cat /tmp/held); for i in $(seq 600); do [ -d /proc/$pid ] || exit 0; sleep 0.05; done; exit 1"],
    }}));
    assert_eq!(
        gone["result"]["code"], 0,
        "the command outlived its client: {gone}"
    );
}

#[test]
fn a_client_says_what_a_launch_says() {
    let Some(server) = Server::start("fcage-session-client-events", &[]) else {
        return;
    };
    let directory = server.socket.parent().expect("a directory").to_path_buf();

    // With an event stream, everything the client says is an event there, and
    // standard error is the command's alone.
    let events = directory.join("ran.events");
    let events_arg = events.to_str().expect("a UTF-8 scratch path");
    let output = common::run_bounded(
        client(
            &server,
            &[
                "--events",
                events_arg,
                "/bin/sh",
                "-c",
                "echo err >&2; exit 4",
            ],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    assert_eq!(output.stderr, b"err\n");
    let said = events_in(&events);
    assert_eq!(kinds(&said), ["hello", "started", "exited"], "{said:?}");
    assert!(
        said[1].get("exec").is_none(),
        "the connection's member: {said:?}"
    );
    assert_eq!(said[2]["code"], 4);
    assert_eq!(said[2]["shell-code"], 4);

    // A command the session cannot run fails as a launch's does.
    let events = directory.join("failed.events");
    let events_arg = events.to_str().expect("a UTF-8 scratch path");
    let output = common::run_bounded(
        client(&server, &["--events", events_arg, "/no/such/command"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let said = events_in(&events);
    assert_eq!(kinds(&said), ["hello", "failed"], "{said:?}");
    let failed = &said[1];
    assert_eq!(failed["error"], "setup", "{failed}");
    assert_eq!(failed["step"], "exec");
    assert_eq!(failed["errno"], "ENOENT");
    assert_eq!(failed["shell-code"], 127);
    assert!(
        failed["text"]
            .as_str()
            .is_some_and(|text| text.starts_with("fcage: ")),
        "{failed}"
    );

    // Without one, its line is on standard error.
    let output = common::run_bounded(
        client(&server, &["/no/such/command"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("fcage: ") && stderr.contains("/no/such/command"),
        "{stderr}"
    );

    // And a session it cannot reach is a failure of its own.
    let output = common::run_bounded(
        Command::new(fcage_path())
            .args(["--exec"])
            .arg(directory.join("absent.sock"))
            .arg("/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no session serves there"), "{stderr}");
}

#[test]
fn a_session_attaches_what_a_launch_attaches() {
    // A forward and the network stack start beside a session's sandbox as
    // beside a launch's, and a publication is said before the session serves.
    // The root is the fixture's, for its `nc`.
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let rootfs = rootfs.to_str().expect("a UTF-8 fixture path");
    // The target's path is reached through its directory's descriptor, as the
    // session's socket is, however long the scratch path.
    let targets = File::open(common::scratch_dir("fcage-session-beside-target"))
        .expect("the target's directory opens");
    let target = format!(
        "/proc/{}/fd/{}/target.sock",
        std::process::id(),
        targets.as_raw_fd()
    );
    let listener = UnixListener::bind(&target).expect("the target binds");
    let answered = std::thread::spawn(move || {
        let (connection, _) = listener.accept().expect("the forward connects");
        let mut reader = BufReader::new(connection);
        let mut line = String::new();
        reader.read_line(&mut line).expect("the request arrives");
        reader
            .into_inner()
            .write_all(line.to_uppercase().as_bytes())
            .expect("the reply is sent");
        line
    });
    let tun = common::require::tun();
    let mut args = vec!["--forward-loopback", "4100", &target];
    if tun {
        args.extend([
            "--netstack",
            "--no-resolv-conf",
            "--netstack-publish",
            "127.0.0.1:0",
            "8080",
        ]);
    }
    let Some(server) = Server::start_on("fcage-session-beside", rootfs, &args) else {
        return;
    };

    let output = common::run_bounded(
        client(
            &server,
            &["/bin/sh", "-c", "echo from-the-session | nc 127.0.0.1 4100"],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"FROM-THE-SESSION\n");
    assert_eq!(
        answered.join().expect("the target's thread finishes"),
        "from-the-session\n"
    );

    let (_, stopped) = server.connect().call(&json!({"id": 1, "method": "stop"}));
    assert_eq!(stopped["result"], json!({}), "{stopped}");
    let (status, stderr, events) = server.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    if !tun {
        assert_eq!(kinds(&events), ["hello", "serving", "ended"], "{events:?}");
        return;
    }
    assert_eq!(
        kinds(&events),
        ["hello", "published", "serving", "ended"],
        "{events:?}"
    );
    let published = &events[1];
    assert_eq!(published["guest-port"], 8080);
    assert!(
        published["address"]
            .as_str()
            .is_some_and(|address| address.starts_with("127.0.0.1:") && !address.ends_with(":0")),
        "{published}"
    );
}

/// Set inside the sandbox to make [`probe_session_impostor`] listen rather than
/// return: the path it listens at there.
const IMPOSTOR: &str = "FCAGE_TEST_SESSION_IMPOSTOR";

/// Inside the sandbox: listens where a session's socket is looked for, as a
/// session that anyone may connect to, and reports what the first client to
/// connect sends.
#[test]
fn probe_session_impostor() {
    let Some(path) = probe::asked(IMPOSTOR) else {
        return;
    };
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("the impostor binds");
    common::set_mode(&path, 0o777);
    probe::report("impostor", "listens");
    let (mut stream, _) = listener.accept().expect("a client connects");
    let mut sent = Vec::new();
    let _ = stream.read_to_end(&mut sent);
    probe::report("sent", sent.len());
    probe::done();
}

/// Starts an impostor of a session in a sandbox with `args`, its socket in
/// `directory`, has a client ask it for a command, and answers the client's
/// status and standard error, the impostor having been sent nothing.
fn exec_at_an_impostor(directory: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = at_an_impostor(directory, args, |socket| {
        common::run_bounded(
            Command::new(fcage_path())
                .arg("--exec")
                .arg(socket)
                .arg("/bin/true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped()),
            PATIENCE,
        )
    });
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Starts an impostor of a server in a sandbox with `args`, its socket in
/// `directory`, and answers what `client` came to at that socket, the impostor
/// having been sent nothing.
pub(super) fn at_an_impostor<T>(
    directory: &Path,
    args: &[&str],
    client: impl FnOnce(&Path) -> T,
) -> T {
    let mut command = Command::new(fcage_path());
    command
        .arg("--host-rootfs")
        .args(args)
        .arg("--bind")
        .arg(directory)
        .arg("/tmp/s");
    let test = common::test_name!(probe_session_impostor);
    common::probing(&mut command, &test, IMPOSTOR, "/tmp/s/s.sock")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut impostor = common::spawn_grouped(&mut command);
    let mut said = BufReader::new(impostor.stdout.take().expect("the output is piped"));
    let mut line = String::new();
    while probe::reported(line.trim_end()) != Some(("impostor", "listens")) {
        line.clear();
        let read = said
            .read_line(&mut line)
            .expect("the impostor's output reads");
        if read == 0 {
            let output = common::finish_bounded(impostor, PATIENCE);
            panic!("the impostor did not listen: {output:?}");
        }
    }
    let came_to = client(&directory.join("s.sock"));
    let mut rest = Vec::new();
    said.read_to_end(&mut rest)
        .expect("the impostor's output reads");
    let mut output = common::finish_bounded(impostor, PATIENCE);
    output.stdout = rest;
    let heard = probe::outcomes_of(&output, "the impostor");
    assert_eq!(heard.get("sent"), "0", "the impostor was sent something");
    came_to
}

#[test]
fn a_client_passes_nothing_to_a_server_inside_a_sandbox() {
    if !common::require::userns() {
        return;
    }
    // A sandbox whose directory holds the socket's can put a socket of its own
    // there. Its uid is the caller's own, as the kernel reports it, so the
    // namespace is what tells it from a session.
    let directory = socket_directory("fcage-session-impostor");
    let (code, stderr) = exec_at_an_impostor(&directory, &[]);
    assert_eq!(code, Some(125), "{stderr}");
    assert!(stderr.contains("another user namespace"), "{stderr}");
}

#[test]
fn a_client_passes_nothing_to_another_users_server() {
    if !common::require::userns() || !common::require::range_map() {
        return;
    }
    // Run as another identity of the caller's subordinate allocation, the
    // impostor's uid is not the caller's.
    let directory = socket_directory("fcage-session-other-user");
    common::set_mode(&directory, 0o777);
    let (code, stderr) = exec_at_an_impostor(
        &directory,
        &["--identity-map", "subordinate", "--run-as", "1000:1000"],
    );
    assert_eq!(code, Some(125), "{stderr}");
    let user = rustix::process::geteuid().as_raw();
    assert!(
        stderr.contains("serves there") && stderr.contains(&format!("is uid {user}")),
        "{stderr}"
    );
}

// ---------------------------------------------------------------------------
// The guide's client
// ---------------------------------------------------------------------------

/// The guide's chapter for a program that drives `fcage`, which prints two
/// programs in Python: one that answers a run's requests, and a client of a
/// session's.
const CHAPTER: &str = include_str!("../../../../docs/src/driving-fcage-from-a-program.md");

/// The chapter's Python listings as it prints them: the program that answers a
/// run's requests, which the ask tests run, and the session's client.
pub(super) fn guide_listings() -> [&'static str; 2] {
    let listings: Vec<&str> = CHAPTER
        .split("\n```python\n")
        .skip(1)
        .map(|listing| {
            let (listing, _) = listing
                .split_once("\n```\n")
                .expect("the listing has an end");
            listing
        })
        .collect();
    listings
        .try_into()
        .expect("the chapter prints two Python listings")
}

/// Whether the host has a `python3` that runs the client, which attaches its
/// descriptors with `socket.send_fds`, Python 3.9's.
pub(super) fn python_runs_the_client() -> bool {
    Command::new("python3")
        .args([
            "-c",
            "import socket, sys; sys.exit(not hasattr(socket, 'send_fds'))",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The client the guide prints, run as it is printed: a command on the
/// client's own streams and its exit code, an argument that is not UTF-8, a
/// refusal's code and exit status, and a report of the session's on standard
/// error. The root is the fixture's, for a `mount` the seccomp roster refuses.
#[test]
fn the_guides_python_client_runs_commands_in_a_session() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() {
        return;
    }
    // The client is a host tool the test drives, so the variable that says a
    // sandbox test must run says this one must.
    if !common::require::USERNS.holds(
        python_runs_the_client(),
        "the host has no python3 with socket.send_fds, Python 3.9's, to run the guide's client",
    ) {
        return;
    }
    let rootfs = rootfs.to_str().expect("a UTF-8 fixture path");
    let Some(server) = Server::start_on(
        "fcage-session-guide-client",
        rootfs,
        &["--seccomp", "curated", "--seccomp-reports"],
    ) else {
        return;
    };
    let directory = server.socket.parent().expect("a directory");
    let [_, client] = guide_listings();
    std::fs::write(directory.join("client.py"), client).expect("the client is written");
    // Run in the socket's directory, naming the socket alone: the scratch path
    // can be longer than a socket's address holds.
    let run = |command: &[&OsStr]| {
        common::run_bounded(
            Command::new("python3")
                .args(["client.py", "s.sock"])
                .args(command)
                .current_dir(directory)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            PATIENCE,
        )
    };
    let text = |words: &[&'static str]| -> Vec<&'static OsStr> {
        words.iter().map(|word| OsStr::new(*word)).collect()
    };

    let output = run(&text(&["/bin/sh", "-c", "echo out; echo err >&2; exit 7"]));
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(output.stdout, b"out\n");
    assert_eq!(output.stderr, b"err\n", "the command's alone");

    // An argument that is not UTF-8 reaches the command as it was given.
    let mut command = text(&["/bin/sh", "-c", "printf %s \"$1\"", "sh"]);
    command.push(OsStr::from_bytes(b"caf\xe9"));
    let output = run(&command);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, b"caf\xe9");

    // A refused exec is said by its code, and exits as a launch of it does.
    let output = run(&text(&["/nonexistent"]));
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("setup: "), "{stderr}");

    // A report of the exec's is said in its own words.
    let output = run(&text(&[
        "/bin/sh",
        "-c",
        "mkdir -p /mnt; mount -t tmpfs none /mnt",
    ]));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("fcage: the seccomp filter denied mount"),
        "{stderr}"
    );
}

/// What the `cgroup.freeze` of the sandbox's cgroup holds.
fn frozen(cgroup: &Path) -> String {
    std::fs::read_to_string(cgroup.join("cgroup.freeze"))
        .expect("the sandbox's cgroup.freeze reads")
        .trim()
        .to_string()
}

#[test]
fn a_session_pauses_its_sandbox_until_a_client_resumes_it() {
    let Some((server, cgroup)) = Server::start_in_a_cgroup("fcage-session-pause", &[]) else {
        return;
    };
    let mut worker = server.connect();
    worker.send(
        &json!({"id": 1, "method": "exec", "params": {"command": "/bin/sleep", "args": ["0.2"]}}),
    );
    assert_eq!(worker.next().expect("started")["event"], "started");

    let mut client = server.connect();
    let ask = |client: &mut Client, id: u64, method: &str| {
        client.send(&json!({"id": id, "method": method}));
        client.response(id).1
    };
    assert_eq!(ask(&mut client, 2, "pause")["result"], json!({}));
    assert_eq!(frozen(&cgroup), "1");
    client.send(&json!({"id": 3, "method": "exec", "params": {"command": "/bin/true"}}));
    let (_, refused) = client.response(3);
    assert_eq!(refused["error"]["code"], "sandbox-paused", "{refused}");
    client.send(&json!({"id": 4, "method": "pause", "params": {"exec": 1}}));
    let (_, refused) = client.response(4);
    assert_eq!(refused["error"]["code"], "invalid-params", "{refused}");

    // The pause is the session's. It outlives the client that asked for it, and
    // another lifts it.
    drop(client);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(frozen(&cgroup), "1");
    let mut client = server.connect();
    assert_eq!(ask(&mut client, 5, "resume")["result"], json!({}));
    let (_, ended) = worker.response(1);
    assert_eq!(ended["result"]["code"], 0, "{ended}");

    // A session that ends while its sandbox is paused resumes it, so the end
    // costs no grace.
    assert_eq!(ask(&mut client, 6, "pause")["result"], json!({}));
    let started = Instant::now();
    assert_eq!(ask(&mut client, 7, "stop")["result"], json!({}));
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "the stop waited {:?}",
        started.elapsed()
    );
    let (status, stderr, _) = server.finish();
    assert!(status.success(), "{stderr}");
}

#[test]
fn a_paused_sandbox_outlives_a_killed_server_until_its_cgroup_is_thawed() {
    let Some((server, cgroup)) = Server::start_in_a_cgroup("fcage-session-pause-lost", &[]) else {
        return;
    };
    let mut client = server.connect();
    client.send(&json!({"id": 1, "method": "pause"}));
    assert_eq!(client.response(1).1["result"], json!({}));
    let init = server.init;
    server.signal(rustix::process::Signal::KILL);
    let _ = server.finish();
    // The init is what ends the sandbox with its caller, and it is paused.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !common::wait_gone(init, Duration::ZERO),
        "the init is paused"
    );
    std::fs::write(cgroup.join("cgroup.freeze"), "0").expect("the cgroup thaws");
    assert!(
        common::wait_gone(init, PATIENCE),
        "the init ends with its caller once it runs"
    );
}

#[test]
fn a_session_without_a_cgroup_refuses_to_pause() {
    let Some(server) = Server::start("fcage-session-pause-refused", &[]) else {
        return;
    };
    let mut client = server.connect();
    for (id, method) in [(1, "pause"), (2, "resume")] {
        client.send(&json!({"id": id, "method": method}));
        let (_, refused) = client.response(id);
        assert_eq!(refused["error"]["code"], "no-cgroup", "{refused}");
    }
    client.send(&json!({"id": 3, "method": "stop"}));
    assert_eq!(client.response(3).1["result"], json!({}));
}
