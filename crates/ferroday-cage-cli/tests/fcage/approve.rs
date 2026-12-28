//! Integration tests for `fcage --approve`: what a person at a terminal is
//! shown of a run's requests, and what typed there answers one.
//!
//! Each test starts an `fcage --netstack-ask` run as the ask tests do, and
//! `fcage --approve` on a pseudoterminal of its own, at which the test plays
//! the person. The tests skip explicitly, on stderr, where the ask tests do.

use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::ask::{Asker, LOOK_UP, fixture, path, requested, response, told};
use crate::common::{self, dns::KNOWN_NAME, fcage_path, pty};
use crate::session::{PATIENCE, Server, at_an_impostor, socket_directory};
use crate::terminal::Session;

/// How long the person waits to be shown something.
const SECONDS: u64 = PATIENCE.as_secs();

/// What ends the line that says the client watches.
const WATCHES: &str = "end with ^D";

/// `fcage --approve` on `socket`, on a terminal of its own.
fn approve(socket: &str) -> Session {
    let mut command = Command::new(fcage_path());
    command.args(["--approve", socket]);
    Session::of(&mut command, pty::winsize(24, 200))
}

/// `fcage --approve` on `asker`'s socket, once it watches.
fn approving(asker: &Asker) -> Session {
    let mut person = approve(path(&asker.socket()));
    shown(&mut person, WATCHES);
    person
}

/// Waits until `person` has been shown `needle`, and returns all they have been
/// shown.
#[track_caller]
fn shown(person: &mut Session, needle: &str) -> String {
    let seen = person.read_until(needle, SECONDS);
    assert!(seen.contains(needle), "never shown {needle:?}: {seen}");
    seen
}

/// The prompt of the request `id` about `rule`.
fn prompt(id: &str, rule: &str) -> String {
    format!("fcage: {id}: allow {rule} for the rest of the run? [y/n] ")
}

/// Ends the command a script holds until `/mnt/go` is there.
fn go(asker: &Asker) {
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
}

/// The outcome of each request `events` say was answered, in order.
fn outcomes(events: &[Value]) -> Vec<(&str, &str)> {
    events
        .iter()
        .filter(|event| event["event"] == "answered")
        .map(|event| {
            let member = |name: &str| event[name].as_str().expect("a string");
            (member("id"), member("outcome"))
        })
        .collect()
}

/// A person allows one destination and refuses the next, each as it is shown,
/// and the client ends with the run.
#[test]
fn a_person_answers_each_request_as_it_is_shown() {
    let script = format!("{LOOK_UP} || exit 8; /usr/bin/nc -w 5 10.9.8.7 81 < /dev/null; true");
    let Some(asker) = Asker::start("fcage-approve", &[], &script) else {
        return;
    };
    let mut person = approving(&asker);
    let before = person.cooked();
    let seen = shown(&mut person, &prompt("ask-1", KNOWN_NAME));
    let asked = format!("fcage: ask-1: the sandbox asks for {KNOWN_NAME}");
    assert!(seen.contains(&asked), "{seen}");
    // Neither yes nor no is asked again.
    person.send("what\n");
    let again = format!("what\r\n{}", prompt("ask-1", KNOWN_NAME));
    shown(&mut person, &again);
    assert_eq!(asker.resolver.asked(), (0, 0), "nothing left the host");
    person.send("y\n");
    let allowed = format!(
        "fcage: ask-1: {KNOWN_NAME} is allowed by process {}",
        person.id()
    );
    shown(&mut person, &allowed);

    let rule = "tcp:10.9.8.7:81";
    let seen = shown(&mut person, &prompt("ask-2", rule));
    assert!(seen.contains("10.9.8.7:81, a local address"), "{seen}");
    person.send("No\n");
    shown(&mut person, &format!("{rule} is refused by process"));
    let status = person.finish();
    assert_eq!(status.code(), Some(0));
    shown(&mut person, "fcage: the run closed the connection");
    pty::assert_restored(&before, &person.settings());

    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    assert_eq!(
        outcomes(&events),
        [("ask-1", "allowed"), ("ask-2", "refused")]
    );
    let granted = events.iter().find(|event| event["event"] == "granted");
    let granted = granted.expect("a granted event");
    assert_eq!(granted["rules"], json!([KNOWN_NAME]), "{granted}");
}

/// What the terminal holds from before a request is shown is no part of its
/// answer. `^D` ends the client, and leaves the request to others.
#[test]
fn what_was_typed_before_a_request_is_no_answer_to_it() {
    let script = "while ! [ -e /mnt/go ]; do sleep 0.05; done; \
                  /usr/bin/nc -w 5 10.9.8.7 81 < /dev/null; true";
    let Some(asker) = Asker::start("fcage-approve-ahead", &[], script) else {
        return;
    };
    let mut person = approving(&asker);
    // A whole line, and the beginning of one, both echoed before the request.
    person.send("y\nyes");
    shown(&mut person, "y\r\nyes");
    let mut watcher = asker.watch();
    go(&asker);
    let request = requested(&mut watcher);
    let prompt = prompt("ask-1", "tcp:10.9.8.7:81");
    shown(&mut person, &prompt);
    person.send("\n");
    // Had the line been `yes`, this would say that it is allowed.
    shown(&mut person, &format!("{prompt}\r\n{prompt}"));
    person.send("\u{4}");
    assert_eq!(person.finish().code(), Some(0));

    watcher.send(&response(&request, json!({"allow": false})));
    assert_eq!(told(&mut watcher)["pid"], std::process::id());
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    assert_eq!(outcomes(&events), [("ask-1", "refused")]);
}

/// Where another client settles the request shown, an answer already on its way
/// to it does not reach the next.
#[test]
fn an_answer_meant_for_a_settled_request_does_not_reach_the_next() {
    let script = "/usr/bin/nc -w 5 10.9.8.7 81 < /dev/null & \
                  while ! [ -e /mnt/go ]; do sleep 0.05; done; \
                  /usr/bin/nc -w 5 10.9.8.7 82 < /dev/null; true";
    let Some(asker) = Asker::start("fcage-approve-settled", &[], script) else {
        return;
    };
    let mut other = asker.watch();
    let first = requested(&mut other);
    let mut person = approving(&asker);
    shown(&mut person, &prompt("ask-1", "tcp:10.9.8.7:81"));
    go(&asker);
    requested(&mut other);
    other.send(&response(&first, json!({"allow": false})));
    let by = format!(
        "tcp:10.9.8.7:81 is refused by process {}",
        std::process::id()
    );
    shown(&mut person, &by);
    let seen = shown(&mut person, "press Enter to see it ");
    let second = prompt("ask-2", "tcp:10.9.8.7:82");
    assert!(!seen.contains(&second), "{seen}");
    person.send("y\n");
    shown(&mut person, &second);
    person.send("n\n");
    shown(&mut person, "tcp:10.9.8.7:82 is refused by process");
    assert_eq!(person.finish().code(), Some(0));
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    assert_eq!(
        outcomes(&events),
        [("ask-1", "refused"), ("ask-2", "refused")]
    );
}

/// A request whose time runs out stays shown, and its answer counts.
#[test]
fn a_request_past_its_time_is_still_answered() {
    let script = "/usr/bin/nc -w 5 10.9.8.7 81 < /dev/null; \
                  while ! [ -e /mnt/go ]; do sleep 0.05; done";
    let timeout = ["--netstack-ask-timeout", "2"];
    let Some(asker) = Asker::start("fcage-approve-late", &timeout, script) else {
        return;
    };
    let mut person = approving(&asker);
    let prompt = prompt("ask-1", "tcp:10.9.8.7:81");
    let seen = shown(&mut person, "an answer still counts for the next attempt");
    // Shown in its time, and what became of it on a line of its own.
    let ran_out = format!("{prompt}\r\nfcage: ask-1: tcp:10.9.8.7:81 is refused, as nobody");
    assert!(seen.contains(&ran_out), "{seen}");
    shown(&mut person, &format!("the next attempt\r\n{prompt}"));
    person.send("y\n");
    shown(&mut person, "tcp:10.9.8.7:81 is allowed by process");
    go(&asker);
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    assert_eq!(
        outcomes(&events),
        [("ask-1", "unanswered"), ("ask-1", "allowed")]
    );
}

/// Without a terminal on both sides there is no person to ask, so nothing is
/// read, and the socket not reached.
#[test]
fn an_answer_is_taken_from_a_terminal_alone() {
    let refusal = "fcage: --approve reads its answers from a person: standard input and standard \
                   output must both be a terminal";
    let (_primary, replica) = pty::pair(24, 80);
    let terminal = || Stdio::from(replica.try_clone().expect("the replica clones"));
    for (stdin, stdout) in [
        (Stdio::null(), terminal()),
        (terminal(), Stdio::piped()),
        (Stdio::null(), Stdio::piped()),
    ] {
        let mut command = Command::new(fcage_path());
        command
            .args(["--approve", "/nonexistent/ask.sock"])
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped());
        let output = common::run_bounded(&mut command, PATIENCE);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{stderr}");
        assert!(stderr.starts_with(refusal), "{stderr}");
    }
}

/// A path where no run asks is refused by the flag that names it, and so is a
/// session's own socket, which has no requests to put.
#[test]
fn a_socket_no_run_asks_on_is_refused() {
    let refused = |socket: &str, why: &str| {
        let mut person = approve(socket);
        assert_eq!(person.finish().code(), Some(125));
        shown(&mut person, why);
    };
    let directory = socket_directory("fcage-approve-refused");
    let at = |name: &str| path(&directory.join(name)).to_string();
    refused(
        &at("absent"),
        &format!("fcage: --approve {}: no run serves there", at("absent")),
    );
    refused("/", "names no socket; give the socket --netstack-ask names");
    std::fs::write(at("file"), b"").expect("a file");
    refused(&at("file"), "file is not a socket");

    let Some(rootfs) = fixture() else {
        return;
    };
    let Some(server) = Server::start_on("fcage-approve-session", &rootfs, &[]) else {
        return;
    };
    refused(
        path(&server.socket),
        "fcage: the server refused to put requests to this client: no method is named \"watch\"",
    );
}

/// A server inside a sandbox, which could show a person anything, is refused
/// before it is sent or read.
#[test]
fn a_server_inside_a_sandbox_is_shown_to_nobody() {
    if !common::require::userns() {
        return;
    }
    let directory = socket_directory("fcage-approve-impostor");
    at_an_impostor(&directory, &[], |socket| {
        let mut person = approve(path(socket));
        assert_eq!(person.finish().code(), Some(125));
        let seen = shown(&mut person, "is answered nothing");
        assert!(seen.contains("another user namespace"), "{seen}");
    });
}
