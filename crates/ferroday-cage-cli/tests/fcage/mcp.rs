//! Integration tests for the library's `examples/mcp-server.toml`: that a server
//! under it talks to its client over standard input and output and nothing else,
//! reaches what the command line gives it, and ends as a client ends one.
//!
//! The server is a shell script of the host's, which answers each line it reads
//! with one line of its own.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use common::{PATIENCE, fcage_path, pty};
use rustix::process::Signal;

use crate::common;

/// The profile, as the library ships it.
const PROFILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ferroday-cage/examples/mcp-server.toml"
);

/// A server that answers each request with what comes of doing it.
const SERVER: &str = r#"
echo "server started" >&2
while read -r verb path; do
    case $verb in
        read) if [ -r "$path" ]; then echo "$(head -c 64 "$path")"; else echo "no $path"; fi ;;
        write) if (echo written > "$path") 2>/dev/null; then echo "wrote $path"; else echo "refused $path"; fi ;;
        env) if env | grep -q "^$path="; then echo "has $path"; else echo "no $path"; fi ;;
        links) grep -c : /proc/net/dev ;;
        start) sleep 300 & echo "$!" ;;
    esac
done
echo "server ended" >&2
"#;

/// `fcage` as a client starts it for [`SERVER`], with `args` before the command.
fn server(args: &[&str]) -> Command {
    let mut command = Command::new(fcage_path());
    command
        .args(["--profile", PROFILE])
        .args(args)
        .args(["--", "/bin/sh", "-c", SERVER])
        .env("CLIENT_TOKEN", "the client's own")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// The client's side of a server's streams.
struct Client {
    child: Child,
    answers: BufReader<std::process::ChildStdout>,
}

impl Client {
    fn of(command: &mut Command) -> Client {
        let mut child = common::spawn_grouped(command);
        let answers = BufReader::new(child.stdout.take().expect("a pipe"));
        Client { child, answers }
    }

    /// Sends `request`, and gives the server's one line back.
    fn ask(&mut self, request: &str) -> String {
        let requests = self.child.stdin.as_mut().expect("a pipe");
        writeln!(requests, "{request}").expect("the server reads");
        let mut line = String::new();
        self.answers
            .read_line(&mut line)
            .expect("the server answers");
        line.trim_end().to_owned()
    }
}

/// The first line the client reads is the server's first answer, so nothing of
/// `fcage`'s own is in the conversation, and the server reaches what it is given
/// alone. It ends with its input, as itself.
#[test]
fn a_server_answers_over_its_pipes_and_reaches_what_it_is_given() {
    if !common::require::seccomp() {
        return;
    }
    let dir = common::scratch_dir("mcp-server");
    let (data, other) = (dir.join("data"), dir.join("other"));
    for made in [&data, &other] {
        std::fs::create_dir(made).expect("a directory is created");
        std::fs::write(made.join("note"), "a note").expect("a file is written");
    }
    std::fs::write(data.join(".env"), "SECRET=1").expect("a file is written");
    let secret = dir.join("token.toml");
    std::fs::write(&secret, "[env]\nAPI_TOKEN = \"open-sesame\"\n").expect("a profile is written");
    let text = |path: &Path| path.to_str().expect("a UTF-8 path").to_owned();
    let (data, other, secret) = (text(&data), text(&other), text(&secret));

    let mut client = Client::of(&mut server(&[
        "--profile",
        &secret,
        // The scratch directory is in view where the host root does not hide it.
        "--hide",
        &text(&dir),
        "--bind",
        &data,
        &data,
        "--hide-matching",
        &data,
        ".env*",
    ]));
    assert_eq!(client.ask(&format!("read {data}/note")), "a note");
    assert_eq!(client.ask(&format!("read {data}/.env")), "");
    assert_eq!(
        client.ask(&format!("write {data}/made")),
        format!("wrote {data}/made")
    );
    assert_eq!(
        client.ask(&format!("read {other}/note")),
        format!("no {other}/note")
    );
    assert_eq!(client.ask("write /usr/made"), "refused /usr/made");
    // The environment is the profiles', not the client's.
    assert_eq!(client.ask("env API_TOKEN"), "has API_TOKEN");
    assert_eq!(client.ask("env CLIENT_TOKEN"), "no CLIENT_TOKEN");
    // The loopback is the one interface.
    assert_eq!(client.ask("links"), "1");

    drop(client.child.stdin.take());
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut client.answers, &mut rest).expect("the stream ends");
    assert_eq!(rest, "", "nothing follows the last answer");
    let out = common::finish_bounded(client.child, PATIENCE);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}: {stderr}", out.status);
    assert!(stderr.contains("server started\n"), "{stderr}");
    assert!(stderr.contains("server ended\n"), "{stderr}");
}

/// The signals a client falls back on end the server, and what it started.
#[test]
fn a_signal_to_fcage_ends_the_server_and_what_it_started() {
    if !common::require::seccomp() {
        return;
    }
    for signal in [Signal::TERM, Signal::KILL] {
        let mut client = Client::of(&mut server(&[]));
        let started = client.ask("start");
        assert!(started.parse::<u32>().is_ok(), "{started}");
        rustix::process::kill_process(rustix::process::Pid::from_child(&client.child), signal)
            .expect("the signal is sent");
        // The server and what it started both hold the output, which this reads
        // to its end, so it fails where either is left.
        client.child.stdout = Some(client.answers.into_inner());
        let out = common::finish_bounded(client.child, PATIENCE);
        assert!(!out.status.success(), "{signal:?}: {}", out.status);
    }
}

/// A client run from a shell has a terminal, which the server cannot open. The
/// command keeps the client's session, so without the profile's hide it could.
#[test]
fn a_server_cannot_open_its_client_s_terminal() {
    if !common::require::seccomp() {
        return;
    }
    let probe = "(echo reached the terminal > /dev/tty) 2>/dev/null || echo refused; echo done";
    let run = |profile: &[&str]| {
        let (primary, replica) = pty::pair(24, 200);
        let mut command = Command::new(fcage_path());
        command.args(profile).args(["--", "/bin/sh", "-c", probe]);
        let mut child = pty::spawn_controlled(&mut command, &replica);
        // The command holds copies of the replica, and a primary with one left
        // never hangs up.
        drop((command, replica));
        let deadline = Instant::now() + PATIENCE;
        let mut seen = String::new();
        while pty::drain_until(&primary, deadline, &mut seen) {}
        let status = child.wait().expect("fcage is waited for");
        assert!(status.success(), "{status}: {seen}");
        seen
    };
    let held = run(&["--profile", PROFILE]);
    assert!(held.contains("refused"), "{held}");
    assert!(!held.contains("reached the terminal"), "{held}");
    let open = run(&["--profile", ":confined", "--stdin", "inherit"]);
    assert!(open.contains("reached the terminal"), "{open}");
}
