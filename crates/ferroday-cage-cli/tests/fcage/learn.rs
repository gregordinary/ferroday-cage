//! Integration tests for `fcage --netstack-learn`: the rules it writes admit
//! the run it learned from and refuse another name at the same address, and the
//! file it writes them to is never one the command chose.
//!
//! The tests skip explicitly, on stderr, on a host that cannot create
//! unprivileged user namespaces, offers no tap device, or has no address of its
//! own for a sandbox to reach.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::common::dns::{Record, Resolver};
use crate::common::{self, PATIENCE, fcage_path};

/// The name the command asks its server for.
const ASKED: &str = "files.example";
/// Another name at that server's address, which the command looks up and asks
/// for nothing.
const BESIDE: &str = "index.example";

/// A web server on the host's own address, two names that lead to it, and the
/// root a command asks for them from.
struct Site {
    rootfs: String,
    address: Ipv4Addr,
    port: u16,
    /// How many requests the server has answered.
    answered: Arc<AtomicUsize>,
    resolver: Resolver,
}

impl Site {
    /// The site, or `None` where the host cannot run a test against it.
    fn open() -> Option<Site> {
        let rootfs = common::fixture_rootfs()?;
        if !common::require::tun() {
            return None;
        }
        let address = common::require::routable_v4()?;
        let listener = TcpListener::bind((address, 0)).expect("a host listener binds");
        let port = listener.local_addr().expect("an address").port();
        let answered = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&answered);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut request = Vec::new();
                let mut bytes = [0u8; 512];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut bytes) {
                        Ok(read) if read > 0 => request.extend_from_slice(&bytes[..read]),
                        _ => break,
                    }
                }
                if request.ends_with(b"\r\n\r\n") {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _ =
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                }
            }
        });
        let zone = [ASKED, BESIDE].map(|name| (name, vec![(name, Record::A(address))]));
        Some(Site {
            rootfs: rootfs.to_str().expect("a UTF-8 fixture path").to_string(),
            address,
            port,
            answered,
            resolver: Resolver::serving(zone.to_vec(), 60),
        })
    }

    /// A script that asks the server for `name`.
    fn ask(&self, name: &str) -> String {
        self.ask_through(name, name)
    }

    /// A script that connects to the server as `through`, and asks it for
    /// `name`.
    fn ask_through(&self, through: &str, name: &str) -> String {
        format!(
            "printf 'GET / HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n' \
             | /usr/bin/nc -w 5 {through} {}",
            self.port
        )
    }

    /// Runs `fcage --rootfs ROOTFS --netstack` with `args`, then `/bin/sh -c
    /// script`.
    fn run(&self, args: &[&str], script: &str) -> Output {
        let mut command = Command::new(fcage_path());
        command
            .args(args)
            .args(["--rootfs", &self.rootfs, "--netstack"])
            .args(["--netstack-upstream", &self.resolver.address().to_string()])
            .args(["--", "/bin/sh", "-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        common::run_bounded(&mut command, PATIENCE)
    }

    /// How many requests the server answers while `run` runs, and what it
    /// returns.
    fn answered<T>(&self, run: impl FnOnce() -> T) -> (usize, T) {
        let before = self.answered.load(Ordering::SeqCst);
        let returned = run();
        (self.answered.load(Ordering::SeqCst) - before, returned)
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The rules under `key` in the `[netstack]` table of the file at `path`.
fn rules(path: &Path, key: &str) -> Vec<String> {
    let text = std::fs::read_to_string(path).expect("the learned file");
    let document: toml::Table = text.parse().expect("a TOML document");
    let rules = document["netstack"]
        .get(key)
        .and_then(|rules| rules.as_array());
    let text = |rule: &toml::Value| rule.as_str().expect("a rule's text").to_string();
    rules.map_or_else(Vec::new, |rules| rules.iter().map(text).collect())
}

/// The learned file, as a profile, admits the run it came from. It refuses the
/// other name at that address, which the run looked up and did not ask for.
#[test]
fn the_learned_rules_admit_their_run_and_refuse_another_name_at_its_address() {
    let Some(site) = Site::open() else {
        return;
    };
    if !site.address.is_private() {
        // A name rule admits no address on the host's own networks, and a run
        // that learns tells only a private range apart, so a list learned from
        // a global address of the host's own does not admit its run.
        common::require::premise_unmet("the host's own address is not a private one");
        return;
    }
    let dir = common::scratch_dir("learn-replay");
    let learned = dir.join("learned.toml");
    let learned = learned.to_str().expect("a UTF-8 path");
    // The other name is resolved last, so it is the flow's own name. The
    // connection is made by address, since one by name would resolve that name
    // again.
    let script = format!(
        "/usr/bin/getent hosts {ASKED}; /usr/bin/getent hosts {BESIDE}; {}",
        site.ask_through(&site.address.to_string(), ASKED)
    );
    let (answered, run) = site.answered(|| site.run(&["--netstack-learn", learned], &script));
    assert!(run.status.success(), "{}", stderr(&run));
    assert_eq!(answered, 1, "{}", stderr(&run));
    assert_eq!(stderr(&run), "", "nothing is left to say of a whole list");
    let Site { address, port, .. } = &site;
    assert_eq!(
        rules(Path::new(learned), "allow"),
        [
            format!("{ASKED}:{port}"),
            // The host's own address, which a name rule admits no flow to.
            format!("tcp:{address}:{port}"),
        ]
    );

    let held = ["--profile", learned];
    let (answered, replay) = site.answered(|| site.run(&held, &script));
    assert_eq!(answered, 1, "{}", stderr(&replay));
    let (answered, other) = site.answered(|| site.run(&held, &site.ask(BESIDE)));
    assert_eq!(answered, 0, "{}", stderr(&other));
    let refused = format!("question for {BESIDE} from");
    assert!(stderr(&other).contains(&refused), "{}", stderr(&other));
}

/// A profile's allow rules are set aside for the run, which `fcage` says, and
/// its deny rules hold, so what they refuse is not learned.
#[test]
fn a_run_that_learns_is_held_to_a_profile_s_deny_rules_and_not_its_allow_rules() {
    let Some(site) = Site::open() else {
        return;
    };
    let dir = common::scratch_dir("learn-profile");
    let profile = dir.join("profile.toml");
    std::fs::write(
        &profile,
        format!("[netstack]\nallow = [\"elsewhere.example\"]\ndeny = [\"{BESIDE}\"]\n"),
    )
    .expect("the profile is written");
    let learned = dir.join("learned.toml");
    let args = [
        "--profile",
        profile.to_str().expect("a UTF-8 path"),
        "--netstack-learn",
        learned.to_str().expect("a UTF-8 path"),
    ];
    let script = format!("{}; {}; true", site.ask(ASKED), site.ask(BESIDE));
    let (answered, run) = site.answered(|| site.run(&args, &script));
    let said = stderr(&run);
    assert_eq!(answered, 1, "{said}");
    assert!(said.contains("sets aside the allow rules"), "{said}");
    assert!(said.contains(&format!("the deny rule {BESIDE}")), "{said}");
    let names: Vec<String> = rules(&learned, "allow")
        .into_iter()
        .filter(|rule| rule.contains("example"))
        .collect();
    assert_eq!(names, [format!("{ASKED}:{}", site.port)]);
}

/// A flow the stack carried until a deny rule refused what it asked for is not
/// learned, and neither is one to a mapped port of the gateway, which no rule
/// decides.
#[test]
fn a_flow_refused_for_its_server_or_granted_by_a_mapped_port_is_not_learned() {
    let Some(site) = Site::open() else {
        return;
    };
    let dir = common::scratch_dir("learn-refused");
    let learned = dir.join("learned.toml");
    let mapped = TcpListener::bind("127.0.0.1:0").expect("a host listener binds");
    let port = mapped.local_addr().expect("an address").port().to_string();
    let args = [
        "--netstack-host-port",
        &port,
        // With its port, the rule refuses the flows to the name on it, and
        // leaves the name's lookup.
        "--netstack-deny",
        &format!("{BESIDE}:{}", site.port),
        "--netstack-learn",
        learned.to_str().expect("a UTF-8 path"),
    ];
    let script = format!(
        "{}; /usr/bin/nc -w 1 10.0.2.2 {port} < /dev/null; true",
        site.ask_through(ASKED, BESIDE)
    );
    let (answered, run) = site.answered(|| site.run(&args, &script));
    let said = stderr(&run);
    assert_eq!(answered, 0, "{said}");
    assert!(said.contains(&format!("it asks for {BESIDE}")), "{said}");
    assert_eq!(rules(&learned, "allow"), Vec::<String>::new(), "{said}");
}

/// A run that reached nothing is written as a table that refuses everything,
/// since an empty allow list admits it.
#[test]
fn a_run_that_reached_nothing_learns_to_refuse_everything() {
    let Some(site) = Site::open() else {
        return;
    };
    let dir = common::scratch_dir("learn-nothing");
    let learned = dir.join("learned.toml");
    let learned = learned.to_str().expect("a UTF-8 path");
    let run = site.run(&["--netstack-learn", learned], "true");
    assert!(run.status.success(), "{}", stderr(&run));
    assert_eq!(rules(Path::new(learned), "allow"), Vec::<String>::new());
    let (answered, held) = site.answered(|| site.run(&["--profile", learned], &site.ask(ASKED)));
    assert_eq!(answered, 0, "{}", stderr(&held));
}

/// The file is made where nothing holds the name: a file there already stops
/// the run before its command, and a link the command leaves there is refused
/// and what it leads to kept.
#[test]
fn the_learned_file_never_replaces_or_follows_what_holds_its_name() {
    let Some(site) = Site::open() else {
        return;
    };
    let dir = common::scratch_dir("learn-file");
    let kept = dir.join("kept.toml");
    std::fs::write(&kept, "kept").expect("the file is written");
    let ran = dir.join("ran");
    let shared = dir.to_str().expect("a UTF-8 path");
    let learn = |path: &Path, script: &str| {
        let path = path.to_str().expect("a UTF-8 path");
        site.run(
            &["--bind", shared, "/mnt", "--netstack-learn", path],
            script,
        )
    };
    let run = learn(&kept, "touch /mnt/ran");
    assert_eq!(run.status.code(), Some(125), "{}", stderr(&run));
    assert!(stderr(&run).contains("the path exists"), "{}", stderr(&run));
    assert!(!ran.exists(), "the command ran");

    let link = dir.join("link.toml");
    let script = format!("ln -s {} /mnt/link.toml", kept.display());
    let run = learn(&link, &script);
    assert_eq!(run.status.code(), Some(125), "{}", stderr(&run));
    assert!(stderr(&run).contains("File exists"), "{}", stderr(&run));
    assert_eq!(std::fs::read_to_string(&kept).expect("the file"), "kept");
}
