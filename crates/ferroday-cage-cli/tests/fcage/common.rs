//! Shared helpers for the `fcage` integration tests.
//!
//! The fixture rootfs is the library crate's: the same pinned tarball, the same
//! script, the same cache directory, reached through `ferroday-cage-testkit`
//! so the code that reaches them is shared too, not just the files. The
//! provisioning is this suite's to supply, through the library `fcage` is built
//! on, as the testkit's documentation explains.

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::Value;

pub use ferroday_cage_testkit::dns;
pub use ferroday_cage_testkit::fd::readable_by;
pub use ferroday_cage_testkit::overlay;
pub use ferroday_cage_testkit::probe;
pub use ferroday_cage_testkit::process::{
    cgroup_of, finish_bounded, idle_over, oom_kills, pid_of, process_state, rerun, rerun_args,
    run_bounded, spawn_grouped, thread_sleeps, wait_gone,
};
pub use ferroday_cage_testkit::pty;
pub use ferroday_cage_testkit::require;
pub use ferroday_cage_testkit::scratch::{
    FIXTURE_DIR, cache_dir, scratch_dir, set_mode, through_descriptor,
};
pub use ferroday_cage_testkit::tar::Tar;
pub use ferroday_cage_testkit::test_name;
pub use ferroday_cage_testkit::wait;

/// Names an `fcage` for the suite to run in place of the one built with it.
///
/// An AppArmor profile attaches to a program by its path, so an `fcage` under
/// the profile it ships is an installed one, which the build cannot produce.
/// The variable gives the suite that binary: every test then runs it, and
/// whatever it launches, as a host that installed it does. It has to be built
/// from the tree the suite is, since the tests hold it to that tree's answers.
pub const INSTALLED: &str = "FERRODAY_CAGE_FCAGE";

/// The `fcage` built with the suite, which no AppArmor profile attaches to.
///
/// A test names it where it runs `fcage` as a tool around the one under test,
/// as the command of which the one under test has to build a sandbox: the
/// profile an installed `fcage` ships refuses a command a user namespace, the
/// `fcage` it runs among them.
pub const BUILT: &str = env!("CARGO_BIN_EXE_fcage");

/// The `fcage` under test: the one [`INSTALLED`] names, or else [`BUILT`].
pub fn fcage_path() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(
        || match std::env::var_os(INSTALLED).filter(|path| !path.is_empty()) {
            Some(path) => path.into_string().unwrap_or_else(|path| {
                panic!("{INSTALLED} names a path that is not UTF-8: {path:?}")
            }),
            None => BUILT.to_string(),
        },
    )
}

/// `command`, an `fcage` over the host's own root, ending with its own last
/// options and the test `test` of this binary as the sandbox's command: a
/// probe, which `variable`, set to `asked`, asks to probe. `test` is the name
/// [`test_name!`] gives, and [`probe::outcomes_of`] reads what it reported.
pub fn probing<'a>(
    command: &'a mut Command,
    test: &str,
    variable: &str,
    asked: impl AsRef<OsStr>,
) -> &'a mut Command {
    command
        .arg("--ro-bind")
        .arg(std::env::current_exe().expect("the test binary has a path"))
        .arg(probe::HOST_ROOT_PROBE_PATH)
        .args(["--setenv", variable])
        .arg(asked)
        .args(["--", probe::HOST_ROOT_PROBE_PATH])
        .args(rerun_args(test))
}

/// How long one run of `fcage` may take before its test fails. Far beyond what
/// any run needs; it exists so a run that never finishes is a failure.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Runs `fcage` with `args` to completion, within [`PATIENCE`], standard input
/// null and the other two captured.
pub fn fcage(args: &[impl AsRef<OsStr>]) -> Output {
    run_bounded(
        Command::new(fcage_path())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    )
}

/// The events an `--events` file at `path` holds, as [`events_of`] reads them.
pub fn events_in(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).expect("the events are readable");
    events_of(&text)
}

/// The events `text` holds, checking each line is one JSON object that names
/// its kind.
pub fn events_of(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| {
            let event: Value = serde_json::from_str(line).expect("each line is JSON");
            assert!(
                event["event"].is_string(),
                "an event names its kind: {line}"
            );
            event
        })
        .collect()
}

/// The kinds of `events`, in order.
pub fn kinds(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event["event"].as_str().expect("a kind"))
        .collect()
}

/// The pinned Alpine minirootfs, provisioned through the library's own tarball
/// provisioner, or `None` when the sandbox tests should skip.
#[track_caller]
pub fn fixture_rootfs() -> Option<&'static std::path::Path> {
    ferroday_cage_testkit::fixture::fixture_rootfs(|tarball, rootfs| {
        ferroday_cage::provision::ensure(
            rootfs,
            &mut ferroday_cage::provision::Tarball::new(tarball),
        )
    })
}

/// How many bytes [`leave_bytes`] sends.
pub const LEFT_BYTES: usize = 300_000;

/// How long [`leave_bytes`]' script runs on once it has begun to send, in
/// seconds.
const LEAVES_AFTER: f64 = 0.5;

/// A script that sends [`LEFT_BYTES`] to `port` on `address`, and exits without waiting for them to be read.
///
/// The sandbox ends with it, and `nc` with the sandbox.
pub fn leave_bytes(address: &str, port: &str) -> String {
    format!(
        "head -c {LEFT_BYTES} /dev/zero | /usr/bin/nc {address} {port} & sleep {LEAVES_AFTER}; exit 0"
    )
}

/// Takes one connection from `listener` on a thread of its own, and reads none
/// of it for longer than [`leave_bytes`] runs. Returns how many bytes then
/// arrived, once the stream has ended, or the error that ended it.
pub fn read_late(
    listener: std::net::TcpListener,
) -> std::thread::JoinHandle<std::io::Result<usize>> {
    std::thread::spawn(move || {
        let (mut connection, _) = listener.accept()?;
        // Twice what the script runs on for once it has connected, so it has
        // exited on a busy host too.
        std::thread::sleep(Duration::from_secs_f64(2.0 * LEAVES_AFTER));
        let mut received = Vec::new();
        std::io::Read::read_to_end(&mut connection, &mut received)?;
        Ok(received.len())
    })
}
