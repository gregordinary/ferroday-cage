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
use std::time::Duration;

use serde_json::Value;

pub use ferroday_cage_testkit::dns;
pub use ferroday_cage_testkit::fd::readable_by;
pub use ferroday_cage_testkit::process::{
    cpu_ticks, finish_bounded, process_state, rerun, rerun_args, run_bounded, spawn_grouped,
};
pub use ferroday_cage_testkit::pty;
pub use ferroday_cage_testkit::require;
pub use ferroday_cage_testkit::scratch::scratch_dir;
pub use ferroday_cage_testkit::tar::Tar;
pub use ferroday_cage_testkit::test_name;
pub use ferroday_cage_testkit::wait;

/// The built binary under test.
pub const FCAGE: &str = env!("CARGO_BIN_EXE_fcage");

/// How long one run of `fcage` may take before its test fails. Far beyond what
/// any run needs; it exists so a run that never finishes is a failure.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Runs `fcage` with `args` to completion, within [`PATIENCE`], standard input
/// null and the other two captured.
pub fn fcage(args: &[impl AsRef<OsStr>]) -> Output {
    run_bounded(
        Command::new(FCAGE)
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
