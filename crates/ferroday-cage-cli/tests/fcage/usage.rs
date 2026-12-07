//! Integration tests for what `fcage` does with a command line it refuses.
//!
//! What the parser answers for every flag under every mode is a unit test's,
//! against `src/args/flags-by-mode.txt`. What a process makes of a refusal is
//! here: the message on standard error with a pointer to the help, nothing on
//! standard output, and the usage status. Every refusal reaches `main` as the
//! parse's one error, so one refusal under each mode stands for the rest of
//! that mode's.

use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crate::common;

/// The built binary under test.
const FCAGE: &str = env!("CARGO_BIN_EXE_fcage");

/// How long one run may take before its test fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// The status a command line `fcage` refuses exits with.
const USAGE: i32 = 2;

/// A path nothing is at, for a mode that takes one: a refusal comes before
/// anything is read.
const NOWHERE: &str = "/nonexistent/fcage-usage";

/// Runs `fcage` with `args`, standard input null and the other two captured.
fn fcage(args: &[&str]) -> Output {
    common::run_bounded(
        Command::new(FCAGE)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    )
}

#[test]
fn a_refusal_by_each_mode_exits_with_the_usage_status() {
    let cases: [(&[&str], &str); 13] = [
        (
            &["--keep-lock", "--", "true"],
            "unrecognized option --keep-lock\n\
             --keep-lock is an option of --remove-rootfs, which is a mode of its own.",
        ),
        (
            &[
                "--restrict",
                "--landlock-ro",
                "/usr",
                "--bind",
                NOWHERE,
                NOWHERE,
                "--",
                "true",
            ],
            "--bind cannot be used with --restrict",
        ),
        (
            &["--remove-rootfs", NOWHERE, "--rootfs", NOWHERE],
            "--rootfs cannot be used with --remove-rootfs",
        ),
        (
            &["--export-rootfs", NOWHERE, "--rootfs", NOWHERE],
            "--rootfs cannot be used with --export-rootfs",
        ),
        (
            &[
                "--changes",
                NOWHERE,
                "--overlay-lower",
                NOWHERE,
                "--rootfs",
                NOWHERE,
            ],
            "--rootfs cannot be used with --changes",
        ),
        (
            &[
                "--apply-changes",
                NOWHERE,
                "--overlay-lower",
                NOWHERE,
                "--to",
                NOWHERE,
                "--rootfs",
                NOWHERE,
            ],
            "--rootfs cannot be used with --apply-changes",
        ),
        (
            &["--exec", NOWHERE, "--rootfs", NOWHERE, "--", "true"],
            "--rootfs cannot be used with --exec",
        ),
        (
            &["--gentoo-variants", "amd64", "--rootfs", NOWHERE],
            "--rootfs cannot be used with --gentoo-variants",
        ),
        (
            &[
                "--gentoo-packages",
                "amd64",
                "--gentoo-binhost",
                "x86-64",
                "--rootfs",
                NOWHERE,
            ],
            "--rootfs cannot be used with --gentoo-packages",
        ),
        (
            &["--gentoo-installed", NOWHERE, "--rootfs", NOWHERE],
            "--rootfs cannot be used with --gentoo-installed",
        ),
        (
            &["--gentoo-keyring-horizon", "--rootfs", NOWHERE],
            "--rootfs cannot be used with --gentoo-keyring-horizon",
        ),
        (
            &["--debian-keyring-horizon", "--rootfs", NOWHERE],
            "--rootfs cannot be used with --debian-keyring-horizon",
        ),
        (
            &["--host-report", "--rootfs", NOWHERE],
            "--rootfs cannot be used with --host-report",
        ),
    ];
    for (args, message) in cases {
        let output = fcage(args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("fcage: {message}\nTry 'fcage --help' for usage.\n"),
            "{args:?}",
        );
    }
}
