//! Integration tests for `fcage --netstack-ask`: what a program that answers
//! the network stack's requests is sent, what its answers do, and who can give
//! one.
//!
//! Each test runs `fcage` on the fixture's root with its events on its standard
//! output, and answers through the session tests' client, since the socket
//! speaks a session's protocol. The tests skip explicitly, on stderr, on a host
//! that cannot create unprivileged user namespaces, offers no tap device, or
//! has no address of its own for a sandbox to reach.

use std::fs::File;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::common::dns::{KNOWN_NAME, Resolver};
use crate::common::{self, fcage_path, kinds};
use crate::session::{
    Client, PATIENCE, Run, Server, answer_inside_a_sandbox, guide_listings, python_runs_the_client,
    socket_directory, spawn,
};

/// Looks up the name the stand-in resolver knows.
pub(super) const LOOK_UP: &str = "/usr/bin/getent hosts resolver.example >&2";
/// The address the resolver gives it.
const RESOLVED: &str = "192.0.2.1";

/// An `fcage --netstack-ask` under test, and the resolver its stack asks.
pub(super) struct Asker {
    pub(super) run: Run,
    pub(super) resolver: Resolver,
    /// The directory the socket is in, which the sandbox has at `/mnt`.
    pub(super) directory: PathBuf,
    /// The same, held open so a client reaches a path longer than a socket's
    /// address through it.
    held: File,
}

impl Asker {
    /// Runs `/bin/sh -c script` with `--netstack-ask` and `args`, and waits
    /// until `fcage` says it asks. `None` where the host cannot, the skip said.
    pub(super) fn start(test: &str, args: &[&str], script: &str) -> Option<Asker> {
        let rootfs = fixture()?;
        let directory = socket_directory(test);
        let socket = directory.join("ask.sock");
        let socket = socket.to_str().expect("a UTF-8 scratch path");
        let resolver = Resolver::new(1);
        let upstream = resolver.address().to_string();
        let shared = directory.to_str().expect("a UTF-8 scratch path");
        let mut all = vec!["--rootfs", &rootfs, "--bind", shared, "/mnt", "--netstack"];
        all.extend(["--netstack-upstream", &upstream, "--netstack-ask", socket]);
        all.extend(args);
        all.extend(["--", "/bin/sh", "-c", script]);
        let mut run = Run::of(spawn(&all));
        let asking = run.wait_for("asking");
        assert_eq!(asking["socket"], socket, "{asking}");
        let held = File::open(&directory).expect("the socket's directory opens");
        Some(Asker {
            run,
            resolver,
            directory,
            held,
        })
    }

    /// The socket's path.
    pub(super) fn socket(&self) -> PathBuf {
        self.directory.join("ask.sock")
    }

    /// A client connected to the socket.
    fn connect(&self) -> Client {
        Client::connect(&reachable(&self.held))
    }

    /// A client that watches.
    pub(super) fn watch(&self) -> Client {
        watching(self.connect())
    }
}

/// The fixture's root, or `None` where the host cannot run a test on its
/// network stack.
pub(super) fn fixture() -> Option<String> {
    let rootfs = common::fixture_rootfs()?;
    if !common::require::tun() {
        return None;
    }
    Some(rootfs.to_str().expect("a UTF-8 fixture path").to_string())
}

/// The ask socket in `directory`, as this process reaches it however long the
/// directory's path is.
fn reachable(directory: &File) -> PathBuf {
    common::through_descriptor(directory).join("ask.sock")
}

/// `client`, once it has asked for the requests.
fn watching(mut client: Client) -> Client {
    let (_, watched) = client.call(&json!({"id": 1, "method": "watch"}));
    assert_eq!(watched["result"], json!({}), "{watched}");
    client
}

/// The next message `client` is sent, which is a request about a destination.
pub(super) fn requested(client: &mut Client) -> Value {
    let request = client.next().expect("a request");
    assert_eq!(request["method"], "allow-destination", "{request}");
    request
}

/// The next message `client` is sent, which says what became of a request.
pub(super) fn told(client: &mut Client) -> Value {
    let event = client.next().expect("an event");
    assert_eq!(event["event"], "answered", "{event}");
    event
}

/// A response to `request` with `result`.
pub(super) fn response(request: &Value, result: Value) -> Value {
    json!({"id": request["id"], "result": result})
}

/// A name no rule matches is put to a client before anything of it leaves the
/// host, and allowed, resolves. The run says each step, and at its end what a
/// profile would state to go without asking.
#[test]
fn an_allowed_name_resolves_and_the_run_says_what_was_granted() {
    let Some(asker) = Asker::start("fcage-ask-allow", &[], LOOK_UP) else {
        return;
    };
    let mut client = asker.connect();
    let (_, hello) = client.call(&json!({"id": 7, "method": "hello"}));
    assert_eq!(hello["result"]["protocol"], 1, "{hello}");
    let mut client = watching(client);
    let request = requested(&mut client);
    let params = &request["params"];
    assert_eq!(params["name"], KNOWN_NAME, "{request}");
    assert_eq!(params["rule"], KNOWN_NAME, "{request}");
    // Two minutes, unless a flag says otherwise.
    let left = params["expires-in"].as_u64().expect("a number");
    assert!((90..=120).contains(&left), "{request}");
    for flows in ["transport", "destination", "local"] {
        assert!(params.get(flows).is_none(), "{request}");
    }
    assert_eq!(asker.resolver.asked(), (0, 0), "nothing left the host");

    client.send(&response(&request, json!({"allow": true})));
    let answered = told(&mut client);
    assert_eq!(answered["id"], request["id"], "{answered}");
    assert_eq!(answered["outcome"], "allowed", "{answered}");
    assert_eq!(answered["pid"], std::process::id(), "{answered}");
    assert_eq!(client.next(), None, "the connection ends with the run");

    let (status, stderr, mut events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    assert!(stderr.contains(RESOLVED), "{stderr}");
    // The command can ask before the run has said it started.
    events.retain(|event| event["event"] != "started");
    assert_eq!(
        kinds(&events),
        ["hello", "asking", "asked", "answered", "granted", "exited"],
        "{events:?}"
    );
    let asked = &events[2];
    assert_eq!(asked["id"], request["id"], "{asked}");
    assert_eq!(asked["name"], KNOWN_NAME, "{asked}");
    assert_eq!(events[3], answered, "the run says what the client is told");
    let granted = &events[4];
    assert_eq!(granted["rules"], json!([KNOWN_NAME]), "{granted}");
    let text = granted["text"].as_str().expect("a line");
    assert!(text.contains(r#"allow = ["resolver.example"]"#), "{text}");
    let socket = asker.directory.join("ask.sock");
    assert!(!socket.exists(), "the run removes its socket");
}

/// A refusal ends the attempt, stands for the next one unasked, and grants
/// nothing. The request says where a flow goes, and that a private address is
/// local. The log says each refusal, and leaves the request to `asked`.
#[test]
fn a_refused_flow_is_refused_again_without_being_asked_about() {
    let connect = "/usr/bin/nc -w 5 10.9.8.7 81 < /dev/null";
    let script = format!("{connect}; {connect}; true");
    let Some(asker) = Asker::start("fcage-ask-refuse", &["--netstack-log"], &script) else {
        return;
    };
    let mut client = asker.watch();
    let request = requested(&mut client);
    let params = &request["params"];
    assert_eq!(params["transport"], "tcp", "{request}");
    assert_eq!(params["destination"], "10.9.8.7:81", "{request}");
    assert_eq!(params["local"], true, "{request}");
    assert_eq!(params["rule"], "tcp:10.9.8.7:81", "{request}");
    client.send(&response(&request, json!({"allow": false})));
    assert_eq!(told(&mut client)["outcome"], "refused");
    assert_eq!(client.next(), None, "the second attempt asks nothing");

    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    let refusals: Vec<&Value> = events
        .iter()
        .filter(|event| event["event"] == "network")
        .map(|event| &event["refusal"])
        .collect();
    assert_eq!(refusals, ["declined", "declined"], "{events:?}");
    assert!(!kinds(&events).contains(&"granted"), "{events:?}");
}

/// Every client that watches is sent the request, one that connects late
/// included, and told what the first answer was. What is not an answer leaves
/// the request to the next.
#[test]
fn the_first_answer_settles_a_request_and_a_malformed_one_does_not() {
    let Some(asker) = Asker::start("fcage-ask-clients", &[], LOOK_UP) else {
        return;
    };
    let mut first = asker.watch();
    let request = requested(&mut first);
    let mut late = asker.connect();
    let refused = |client: &mut Client, message: &Value, code: &str| {
        client.send(message);
        let error = client.next().expect("a refusal");
        assert_eq!(error["error"]["code"], code, "{error}");
        assert_eq!(error["id"], message["id"], "{error}");
    };
    let allow = response(&request, json!({"allow": true}));
    refused(&mut late, &allow, "invalid-request");
    let mut late = watching(late);
    let again = requested(&mut late);
    assert_eq!(again["id"], request["id"], "{again}");
    assert_eq!(again["params"]["name"], KNOWN_NAME, "{again}");

    let watch = json!({"id": 2, "method": "watch"});
    refused(&mut first, &watch, "busy");
    let exec = json!({"id": 3, "method": "exec", "params": {"command": "/bin/true"}});
    refused(&mut first, &exec, "method-not-found");
    // An answer is for what was asked, so one that names a rule, or says
    // neither yes nor no, is no answer.
    for result in [
        json!({"allow": true, "rule": "*.example"}),
        json!({"rule": "*.example"}),
        json!({"allow": "yes"}),
        json!({}),
        json!(true),
    ] {
        refused(&mut first, &response(&request, result), "invalid-result");
    }
    let error = json!({"id": request["id"], "error": {"code": "none", "text": "no"}});
    refused(&mut first, &error, "invalid-result");
    let member = json!({"id": request["id"], "result": {"allow": true}, "rule": "*.example"});
    refused(&mut first, &member, "invalid-request");
    let other = json!({"id": "ask-99", "result": {"allow": true}});
    refused(&mut first, &other, "no-such-request");
    assert_eq!(asker.resolver.asked(), (0, 0), "none of it was an answer");

    late.send(&allow);
    assert_eq!(told(&mut late)["outcome"], "allowed");
    assert_eq!(told(&mut first)["outcome"], "allowed");
    let (status, stderr, _) = asker.run.finish();
    assert!(status.success(), "{stderr}");
}

/// A request nobody answers in time is refused, and an answer that comes after
/// admits the sandbox's next attempt without another request.
#[test]
fn a_late_answer_counts_for_the_next_attempt() {
    let Some(address) = common::require::routable_v4() else {
        return;
    };
    let listener = TcpListener::bind((address, 0)).expect("a host listener binds");
    let server: SocketAddr = listener.local_addr().expect("an address");
    std::thread::spawn(move || listener.incoming().for_each(drop));
    let connect = format!(
        "/usr/bin/nc -w 10 {address} {} < /dev/null >&2",
        server.port()
    );
    let script = format!(
        "{connect} && exit 8; touch /mnt/refused; \
         while ! [ -e /mnt/again ]; do sleep 0.05; done; {connect}"
    );
    // Up before the kernel repeats a SYN, after a second. One that came as the
    // first was refused would be asked about as an attempt of its own.
    let timeout = ["--netstack-ask-timeout", "0.5"];
    let Some(asker) = Asker::start("fcage-ask-late", &timeout, &script) else {
        return;
    };
    let mut client = asker.watch();
    let request = requested(&mut client);
    let rule = format!("tcp:{server}");
    assert_eq!(request["params"]["rule"], rule, "{request}");
    let unanswered = told(&mut client);
    assert_eq!(unanswered["id"], request["id"], "{unanswered}");
    assert_eq!(unanswered["outcome"], "unanswered", "{unanswered}");
    assert!(unanswered.get("pid").is_none(), "{unanswered}");
    let refused = asker.directory.join("refused");
    common::wait::until(PATIENCE, "the first attempt to be refused", || {
        refused.exists()
    });

    client.send(&response(&request, json!({"allow": true})));
    assert_eq!(told(&mut client)["outcome"], "allowed");
    std::fs::write(asker.directory.join("again"), b"").expect("the command goes on");
    assert_eq!(client.next(), None, "the next attempt asks nothing");
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{status}: {stderr}");
    let granted = events.iter().find(|event| event["event"] == "granted");
    let rules = &granted.expect("a granted event")["rules"];
    assert_eq!(*rules, json!([rule]));
}

/// The stack asks again about what nobody answered, and the new request is then
/// the one to answer. One about anything else is still answered late.
#[test]
fn a_request_made_again_takes_the_place_of_the_one_nobody_answered() {
    let connect = |port: u16| format!("/usr/bin/nc -w 5 10.9.8.7 {port} < /dev/null");
    let script = format!(
        "while ! [ -e /mnt/watched ]; do sleep 0.05; done; {}; {}; {}; \
         while ! [ -e /mnt/go ]; do sleep 0.05; done",
        connect(81),
        connect(82),
        connect(81)
    );
    let timeout = ["--netstack-ask-timeout", "0.3"];
    let Some(asker) = Asker::start("fcage-ask-again", &timeout, &script) else {
        return;
    };
    let mut client = asker.watch();
    std::fs::write(asker.directory.join("watched"), b"").expect("the command goes on");
    // Each request is sent, and then said to be unanswered.
    let mut requests = Vec::new();
    for _ in 0..3 {
        requests.push(requested(&mut client));
        assert_eq!(told(&mut client)["outcome"], "unanswered");
    }
    let [first, other, again] = &requests[..] else {
        panic!("three requests: {requests:?}");
    };
    assert_eq!(first["params"]["rule"], again["params"]["rule"]);
    assert_ne!(first["id"], again["id"]);
    client.send(&response(first, json!({"allow": true})));
    let error = client.next().expect("a refusal");
    assert_eq!(error["error"]["code"], "no-such-request", "{error}");
    for (request, allow, outcome) in [(other, true, "allowed"), (again, false, "refused")] {
        client.send(&response(request, json!({"allow": allow})));
        let answered = told(&mut client);
        assert_eq!(answered["id"], request["id"], "{answered}");
        assert_eq!(answered["outcome"], outcome, "{answered}");
    }
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    let granted = events.iter().find(|event| event["event"] == "granted");
    let rules = &granted.expect("a granted event")["rules"];
    assert_eq!(*rules, json!([other["params"]["rule"]]));
}

/// A request stays answerable once its time is up until 32 others have run out
/// after it.
#[test]
fn only_so_many_requests_wait_for_a_late_answer() {
    const KEPT: usize = 32;
    let script = format!(
        "for port in $(seq 1 {}); do /usr/bin/nc -w 5 10.9.8.7 $port < /dev/null; done; \
         while ! [ -e /mnt/go ]; do sleep 0.05; done",
        KEPT + 1
    );
    let timeout = ["--netstack-ask-timeout", "0.05"];
    let Some(asker) = Asker::start("fcage-ask-many", &timeout, &script) else {
        return;
    };
    // The first can have come and gone before the client watches, and is the
    // one that is let go of.
    let mut client = asker.watch();
    let last = format!("ask-{}", KEPT + 1);
    while told_or_asked(&mut client) != last {}
    let allow = |id: &str| json!({"id": id, "result": {"allow": true}});
    client.send(&allow("ask-1"));
    let error = client.next().expect("a refusal");
    assert_eq!(error["error"]["code"], "no-such-request", "{error}");
    client.send(&allow("ask-2"));
    assert_eq!(told(&mut client)["outcome"], "allowed");
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let (status, stderr, _) = asker.run.finish();
    assert!(status.success(), "{stderr}");
}

/// Reads one message of `client`'s, and returns the id of the request it says
/// nobody answered, or an empty one for a request.
fn told_or_asked(client: &mut Client) -> String {
    let message = client.next().expect("a message");
    match message["outcome"].as_str() {
        Some(outcome) => {
            assert_eq!(outcome, "unanswered", "{message}");
            message["id"].as_str().expect("an id").to_string()
        }
        None => String::new(),
    }
}

/// The socket serves 16 clients at once, and one that goes gives its place
/// back. One that asks nothing more is let go of, unless it watches.
#[test]
fn a_client_that_goes_gives_its_place_back() {
    const BOUND: usize = 16;
    let script = "while ! [ -e /mnt/go ]; do sleep 0.05; done; \
                  /usr/bin/nc -w 5 10.9.8.7 81 < /dev/null; true";
    let Some(mut asker) = Asker::start("fcage-ask-bound", &[], script) else {
        return;
    };
    let hello = json!({"id": 1, "method": "hello"});
    let mut held: Vec<Client> = (0..BOUND).map(|_| asker.connect()).collect();
    for client in &mut held {
        let (_, answer) = client.call(&hello);
        assert_eq!(answer["result"]["protocol"], 1, "{answer}");
    }
    let refused = asker.connect().next().expect("a refusal");
    assert_eq!(
        refused["error"]["code"], "too-many-connections",
        "{refused}"
    );
    let text = asker.run.wait_for("warning")["text"].to_string();
    assert!(
        text.contains("to the ask socket past the 16 served at once"),
        "{text}"
    );

    // Two shut their sending side. The one that watches still hears.
    let mut watcher = watching(held.pop().expect("a client"));
    let mut done = held.pop().expect("a client");
    watcher.half_close();
    done.half_close();
    assert_eq!(done.next(), None, "nothing more is asked or owed");
    drop(held);
    common::wait::until(PATIENCE, "a place to be given back", || {
        let mut client = asker.connect();
        client.send(&hello);
        client
            .next()
            .is_some_and(|answer| answer["result"]["protocol"] == 1)
    });
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let request = requested(&mut watcher);
    let mut other = asker.watch();
    assert_eq!(requested(&mut other)["id"], request["id"]);
    other.send(&response(&request, json!({"allow": false})));
    assert_eq!(told(&mut watcher)["outcome"], "refused");
    let (status, stderr, _) = asker.run.finish();
    assert!(status.success(), "{stderr}");
}

/// With nobody to answer, a run says what it asked, and what is still open as
/// it ends is said to be unanswered.
#[test]
fn a_request_open_as_the_run_ends_is_said_to_be_unanswered() {
    let script = "/usr/bin/nc -w 30 10.9.8.7 81 < /dev/null & \
                  while ! [ -e /mnt/go ]; do sleep 0.05; done";
    let Some(mut asker) = Asker::start("fcage-ask-open", &[], script) else {
        return;
    };
    let asked = asker.run.wait_for("asked");
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    let answered = events.iter().find(|event| event["event"] == "answered");
    let answered = answered.expect("an answered event");
    assert_eq!(answered["id"], asked["id"], "{answered}");
    assert_eq!(answered["outcome"], "unanswered", "{answered}");
    let text = answered["text"].as_str().expect("a line");
    assert!(text.contains("when the run ended"), "{text}");
}

/// A session's sandbox is asked about as a launch's is, on a socket of its own.
#[test]
fn a_session_asks_on_a_socket_of_its_own() {
    let Some(rootfs) = fixture() else {
        return;
    };
    let directory = socket_directory("fcage-ask-session");
    let socket = directory.join("ask.sock");
    let resolver = Resolver::new(1);
    let upstream = resolver.address().to_string();
    let args = ["--netstack", "--netstack-upstream", &upstream];
    let ask = [
        "--netstack-ask",
        socket.to_str().expect("a UTF-8 scratch path"),
    ];
    let args = [&args[..], &ask].concat();
    let Some(server) = Server::start_on("fcage-ask-session-served", &rootfs, &args) else {
        return;
    };
    let held = File::open(&directory).expect("the socket's directory opens");
    let mut client = watching(Client::connect(&reachable(&held)));
    let mut session = server.connect();
    session.send(&json!({"id": 2, "method": "exec", "params": {
        "command": "/usr/bin/getent",
        "args": ["hosts", KNOWN_NAME],
    }}));
    let request = requested(&mut client);
    client.send(&response(&request, json!({"allow": true})));
    assert_eq!(told(&mut client)["outcome"], "allowed");
    let started = session.next().expect("the exec's start");
    assert_eq!(started["event"], "started", "{started}");
    let ended = session.next().expect("the exec's end");
    assert_eq!(ended["result"]["code"], 0, "{ended}");
    session.send(&json!({"id": 3, "method": "stop"}));
    let (status, stderr, events) = server.finish();
    assert!(status.success(), "{stderr}");
    assert_eq!(
        kinds(&events),
        [
            "hello", "asking", "serving", "asked", "answered", "granted", "ended"
        ],
        "{events:?}"
    );
    assert!(!socket.exists(), "the session removes both sockets");
}

/// The answering program the guide prints, run as it is printed: it allows a
/// name in its domain, refuses one outside it and a flow, and ends with the run.
#[test]
fn the_guides_python_program_answers_a_run() {
    if !common::require::USERNS.holds(
        python_runs_the_client(),
        "the host has no python3 with socket.send_fds, Python 3.9's, to run the guide's program",
    ) {
        return;
    }
    let script = format!(
        "while ! [ -e /mnt/go ]; do sleep 0.05; done; {LOOK_UP} || exit 8; \
         /usr/bin/getent hosts example.net && exit 9; \
         /usr/bin/nc -w 5 10.9.8.7 81 < /dev/null && exit 10; true"
    );
    let Some(asker) = Asker::start("fcage-ask-guide", &[], &script) else {
        return;
    };
    let [program, _] = guide_listings();
    std::fs::write(asker.directory.join("answer.py"), program).expect("the program is written");
    let (_, domain) = KNOWN_NAME.split_once('.').expect("a name in a domain");
    // In the socket's directory, whose path can be longer than a socket's
    // address holds.
    let program = common::spawn_grouped(
        Command::new("python3")
            .args(["answer.py", "ask.sock", domain])
            .current_dir(&asker.directory)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let (status, stderr, events) = asker.run.finish();
    assert!(status.success(), "{stderr}");
    let answered: Vec<(&str, &str)> = events
        .iter()
        .filter(|event| event["event"] == "answered")
        .map(|event| {
            let member = |name: &str| event[name].as_str().expect("a string");
            (member("rule"), member("outcome"))
        })
        .collect();
    assert_eq!(
        answered,
        [
            (KNOWN_NAME, "allowed"),
            ("example.net", "refused"),
            ("tcp:10.9.8.7:81", "refused"),
        ]
    );
    let output = common::finish_bounded(program, PATIENCE);
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(said.lines().count(), 3, "each answer once: {output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// A process of a sandbox cannot answer for one.
#[test]
fn a_peer_inside_a_sandbox_cannot_answer() {
    let hold = "while ! [ -e /mnt/go ]; do sleep 0.05; done";
    let Some(mut asker) = Asker::start("fcage-ask-peer", &[], hold) else {
        return;
    };
    let answer = answer_inside_a_sandbox(&asker.socket());
    assert_eq!(answer["error"]["code"], "peer-refused", "{answer}");
    let warning = asker.run.wait_for("warning");
    let text = warning["text"].as_str().expect("a line");
    assert!(
        text.contains("refused a connection to the ask socket"),
        "{text}"
    );
    let _ = asker.watch();
    std::fs::write(asker.directory.join("go"), b"").expect("the command goes on");
    let (status, stderr, _) = asker.run.finish();
    assert!(status.success(), "{stderr}");
}

/// The socket's path is held to a session's rules before anything runs, and
/// without an event stream the run says each step on standard error.
#[test]
fn a_path_is_refused_by_the_flag_that_names_it_and_lines_say_the_rest() {
    let Some(rootfs) = fixture() else {
        return;
    };
    let directory = socket_directory("fcage-ask-placement");
    let socket = directory.join("ask.sock");
    let run = |script: &str| {
        let mut command = Command::new(fcage_path());
        command
            .args(["--rootfs", &rootfs, "--netstack", "--netstack-ask"])
            .arg(&socket)
            .args(["--netstack-ask-timeout", "0.2", "--", "/bin/sh", "-c"])
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = common::run_bounded(&mut command, PATIENCE);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.code(), stderr)
    };
    std::fs::write(&socket, b"").expect("something holds the path");
    let (code, stderr) = run("echo ran >&2");
    assert_eq!(code, Some(125), "{stderr}");
    let refusal = format!("fcage: --netstack-ask {}: the path exists", path(&socket));
    assert!(stderr.starts_with(&refusal), "{stderr}");
    assert!(!stderr.contains("ran"), "{stderr}");
    std::fs::remove_file(&socket).expect("the path is free");

    let (code, stderr) = run("/usr/bin/nc -w 5 10.9.8.7 81 < /dev/null; true");
    assert_eq!(code, Some(0), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let asking = format!(
        "fcage: asking on {} before a destination is refused",
        path(&socket)
    );
    assert_eq!(lines[0], asking, "{stderr}");
    assert_eq!(
        lines[1],
        "fcage: ask-1: the sandbox asks for tcp to 10.9.8.7:81, a local address; allowing it \
         adds the rule tcp:10.9.8.7:81",
        "{stderr}"
    );
    // The request's end, and the refusal that came of it, which a run that asks
    // writes with no rule and no log to ask for it.
    for said in [
        "fcage: ask-1: tcp:10.9.8.7:81 is refused, as nobody answered in time",
        "fcage: the network stack refused tcp from ",
    ] {
        assert!(
            lines.iter().any(|line| line.starts_with(said)),
            "{said}: {stderr}"
        );
    }
}

/// `path` as `fcage` writes it.
pub(super) fn path(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 scratch path")
}
