//! Integration tests for `fcage --gentoo-keyring-horizon` and
//! `--debian-keyring-horizon`: a line per certificate of the keyring, then one
//! of how far apart their expiries run.
//!
//! The keyrings are the ones the library vendors, or a file the test writes, so
//! nothing here reaches the network or builds a sandbox, and nothing skips.
//! What a certificate reports depends on the clock, so the lines are held to
//! their shape rather than to their dates.

use std::process::Output;

use crate::common::{self, fcage};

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

/// A keyring of one throwaway certificate, as hexadecimal. Its user id holds an
/// escape sequence that sets a terminal's clipboard, a line break followed by a
/// summary line of its own, and a tab: `A keyring ESC ]52;c;aGk= BEL LF 9
/// certificates, 9 can sign TAB forged`.
const HOSTILE: &str = "\
    c626046b204b0a1bbc8dc10b1f16ebdb6adf3c401bcbe6e8ad89ff2a78111c136277d4152860\
    e6a7cd3841206b657972696e67201b5d35323b633b61476b3d070a3920636572746966696361\
    7465732c20392063616e207369676e09666f72676564c28204131b08002e05026b204b0a1621\
    04da25917199eea34aa5e562d5d03eb774ed80c449021b03021e01010b011501160127021901\
    000a0910d03eb774ed80c44973554c23c3ad22fbd70af087f2fad5c9f55488a4721c74817c43\
    0768334cf49b7a96ae553ef56774973edb3e5efd997671c4a2d9b671a15392f9fdf5a8a68908\
    7c06";

/// A certificate's user id is its maker's, and this listing is how a keyring one
/// was handed is looked at: it is printed with its control characters escaped,
/// on its certificate's own line.
#[test]
fn a_user_id_neither_drives_the_terminal_nor_forges_a_line() {
    let scratch = common::scratch_dir("fcage-debian-keyring-hostile");
    let named = scratch.join("hostile.gpg");
    let bytes: Vec<u8> = (0..HOSTILE.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&HOSTILE[at..at + 2], 16).expect("hexadecimal"))
        .collect();
    std::fs::write(&named, bytes).expect("the keyring is writable");
    let output = fcage(&[
        "--debian-keyring-horizon",
        "--debian-keyring",
        named.to_str().expect("a UTF-8 scratch path"),
    ]);
    assert_eq!(listed(&output), 1);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains(
            "\tA keyring \\u{1b}]52;c;aGk=\\u{7}\\n9 certificates, 9 can sign\\tforged\n"
        ),
        "{text:?}"
    );
}
