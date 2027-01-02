//! Integration tests for `fcage --die-with-parent`: what goes with a caller that
//! is killed.
//!
//! Each `fcage` is started by a shell, which the test kills with `SIGKILL`, as
//! nothing the shell could pass on.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};

use crate::common::{self, PATIENCE, fcage_path};
use crate::session::{Run, Server};

/// An `fcage` a shell started, and the command it runs.
struct Started {
    /// The shell, whose standard output is `fcage`'s events.
    shell: Run,
    /// The shell's process.
    parent: u32,
    /// The process of `fcage`.
    fcage: u32,
    /// The process its `started` event names.
    command: u32,
}

impl Started {
    /// Has a shell start `fcage` with `args`, and waits until its command runs.
    fn by_a_shell(scratch: &Path, args: &[&str]) -> Started {
        let pid = scratch.join("pid");
        let child = common::spawn_grouped(
            Command::new("/bin/sh")
                .args(["-c", r#""$0" "$@" & echo $! > "$FCAGE_TEST_PID"; wait"#])
                .arg(fcage_path())
                .args(["--events", "/dev/stdout"])
                .args(args)
                .env("FCAGE_TEST_PID", &pid)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        let parent = child.id();
        let mut shell = Run::of(child);
        let command = shell.wait_for("started")["pid"].as_u64().expect("a pid");
        let mut fcage = None;
        common::wait::until(PATIENCE, "the shell names no fcage", || {
            fcage = std::fs::read_to_string(&pid)
                .ok()
                .and_then(|pid| pid.trim().parse().ok());
            fcage.is_some()
        });
        Started {
            shell,
            parent,
            fcage: fcage.expect("checked above"),
            command: u32::try_from(command).expect("a pid fits"),
        }
    }
}

/// Kills the process `pid`.
fn kill(pid: u32) {
    let pid = Pid::from_raw(i32::try_from(pid).expect("a pid fits")).expect("a pid is not zero");
    kill_process(pid, Signal::KILL).expect("the process is signaled");
}

const SLEEPER: [&str; 3] = ["--", "/bin/sleep", "600"];

#[test]
fn a_tied_launch_ends_with_the_process_that_started_it() {
    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("fcage-parent-launch");
    let mut args = vec!["--host-rootfs", "--die-with-parent"];
    args.extend(SLEEPER);
    let started = Started::by_a_shell(&scratch, &args);
    kill(started.parent);
    assert!(
        common::wait_gone(started.fcage, PATIENCE),
        "fcage outlived its parent"
    );
    assert!(
        common::wait_gone(started.command, PATIENCE),
        "the sandbox outlived fcage"
    );
    let _ = started.shell.finish();
}

#[test]
fn a_launch_outlives_the_process_that_started_it_unless_it_is_tied() {
    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("fcage-parent-untied");
    let mut args = vec!["--host-rootfs"];
    args.extend(SLEEPER);
    let started = Started::by_a_shell(&scratch, &args);
    kill(started.parent);
    assert!(
        !common::wait_gone(started.fcage, Duration::from_millis(500)),
        "nothing ties fcage to its parent"
    );
    kill(started.fcage);
    assert!(common::wait_gone(started.command, PATIENCE));
    let _ = started.shell.finish();
}

#[test]
fn a_tied_client_ends_with_its_parent_and_its_command_with_it() {
    let Some(server) = Server::start("fcage-parent-exec", &[]) else {
        return;
    };
    let scratch = common::scratch_dir("fcage-parent-exec-pid");
    let socket = server.socket.to_str().expect("a UTF-8 path").to_string();
    let mut args = vec!["--exec", socket.as_str(), "--die-with-parent"];
    args.extend(SLEEPER);
    let started = Started::by_a_shell(&scratch, &args);
    kill(started.parent);
    assert!(
        common::wait_gone(started.fcage, PATIENCE),
        "the client outlived its parent"
    );
    assert!(
        common::wait_gone(started.command, PATIENCE),
        "the exec outlived its client"
    );
    let _ = started.shell.finish();
}
