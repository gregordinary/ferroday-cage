//! Integration tests for `fcage --gentoo-keyring-horizon` and
//! `--debian-keyring-horizon`: a line per certificate of the keyring, then one
//! of how far apart their expiries run.
//!
//! The keyrings are the ones the library vendors, or a file the test writes, so
//! nothing here reaches the network or builds a sandbox, and nothing skips.
//! What a certificate reports depends on the clock, so the lines are held to
//! their shape rather than to their dates.

use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crate::common;

/// The built binary under test.
const FCAGE: &str = env!("CARGO_BIN_EXE_fcage");

/// How long one run may take before its test fails.
const PATIENCE: Duration = Duration::from_secs(60);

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

/// Holds `output` to a horizon's listing: success, nothing on standard error,
/// and a line per certificate, each its fingerprint, whether it signs, its
/// expiry and its user id, then the count; returns how many certificates.
fn listed(output: &Output) -> usize {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout.clone()).expect("the listing is UTF-8");
    let (summary, certificates) = text
        .lines()
        .collect::<Vec<_>>()
        .split_last()
        .map(|(summary, rest)| (summary.to_string(), rest.to_vec()))
        .expect("the listing has a summary");
    for line in &certificates {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 4, "{line:?}");
        assert!(
            fields[0].len() == 40
                && fields[0]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase()),
            "{line:?}"
        );
        assert!(matches!(fields[1], "signs" | "cannot-sign"), "{line:?}");
        assert!(
            fields[2] == "never" || fields[2] == "unknown" || fields[2].parse::<i64>().is_ok(),
            "{line:?}"
        );
    }
    assert!(
        summary.starts_with(&format!("{} certificates, ", certificates.len())),
        "{summary:?}"
    );
    certificates.len()
}

#[test]
fn the_gentoo_keyring_lists_its_release_certificates() {
    assert_eq!(listed(&fcage(&["--gentoo-keyring-horizon"])), 4);
}

#[test]
fn the_debian_keyring_lists_the_embedded_keyring() {
    assert!(listed(&fcage(&["--debian-keyring-horizon"])) > 0);
}

/// `--debian-keyring` names the keyring the listing reads, and one that is not
/// a keyring is refused as a bootstrap's build refuses it, naming the file.
#[test]
fn a_named_debian_keyring_is_read_and_refused_where_it_is_none() {
    let scratch = common::scratch_dir("fcage-debian-keyring-horizon");
    let named = scratch.join("not-a-keyring.gpg");
    std::fs::write(&named, b"not a keyring").expect("the file is writable");
    let output = fcage(&[
        "--debian-keyring-horizon",
        "--debian-keyring",
        named.to_str().expect("a UTF-8 scratch path"),
    ]);
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&named.display().to_string())
            && stderr.contains("not usable as a trust anchor"),
        "{stderr}"
    );
}
