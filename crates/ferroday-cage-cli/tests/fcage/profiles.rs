//! Integration tests for profiles that build on one another: the shipped ones
//! held to what they compose to, and what a launch takes of several.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ferroday_cage_testkit::{process, record};
use serde_json::{Value, json};

use crate::common::{self, PATIENCE, fcage, fcage_path};

/// The library's example profiles.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ferroday-cage/examples");

/// What each profile that extends another composes to, in the library's
/// fixtures, where the `agent-tools` example reads its own.
const RECORDS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ferroday-cage/tests/fixtures/composed-profiles"
);

/// Every shipped profile that extends another composes to the record of it, so
/// a change to a preset arrives as a diff of each profile it changes.
#[test]
fn each_shipped_profile_composes_to_its_record() {
    let mut extending = Vec::new();
    for entry in std::fs::read_dir(EXAMPLES).expect("the examples are readable") {
        let path = entry.expect("an example").path();
        if path.extension().is_none_or(|extension| extension != "toml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("the profile is readable");
        let table: toml::Table = text.parse().expect("the profile parses");
        if !table.contains_key("extends") {
            continue;
        }
        let name = PathBuf::from(path.file_name().expect("a name"));
        // Run beside the profile, so what names it there names it anywhere.
        let mut command = Command::new(fcage_path());
        command
            .current_dir(EXAMPLES)
            .args(["--print-profile", "--profile"])
            .arg(&name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = process::run_bounded(&mut command, PATIENCE);
        assert!(out.status.success(), "{}: {out:?}", name.display());
        let composed = String::from_utf8(out.stdout).expect("UTF-8");
        record::as_recorded(&Path::new(RECORDS).join(&name), &composed);
        extending.push(name);
    }
    extending.sort();
    // A record of a profile that is gone, or extends nothing now, is stale.
    let mut recorded: Vec<PathBuf> = std::fs::read_dir(RECORDS)
        .expect("the records are readable")
        .map(|entry| PathBuf::from(entry.expect("a record").file_name()))
        .collect();
    recorded.sort();
    assert_eq!(recorded, extending);
    assert!(extending.len() >= 4, "{extending:?}");
}

/// A launch takes the profiles it is given as `--print-profile` prints them:
/// what is printed, given back as the one profile, resolves alike.
#[test]
fn a_launch_resolves_what_print_profile_prints() {
    if !common::require::userns() {
        return;
    }
    let dir = common::scratch_dir("profiles-as-one");
    let local = dir.join("local.toml");
    std::fs::write(
        &local,
        "[env]\nFOO = \"bar\"\n[hardening.seccomp]\nrelax = [\"unshare\"]\n\
         [netstack]\nallow = [\"example.com:443\"]\n",
    )
    .expect("the profile is written");
    let local = local.to_str().expect("a UTF-8 path");
    let printed = fcage(&[
        "--print-profile",
        "--profile",
        ":registries",
        "--profile",
        local,
    ]);
    assert!(printed.status.success(), "{printed:?}");
    let whole = dir.join("whole.toml");
    std::fs::write(&whole, &printed.stdout).expect("the profile is written");

    let resolved = |profiles: &[&str]| -> Value {
        let mut args = profiles.to_vec();
        args.extend(["--netstack", "--print-resolved", "--json", "--", "true"]);
        let out = fcage(&args);
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).expect("JSON")
    };
    let several = resolved(&["--profile", ":registries", "--profile", local]);
    let one = resolved(&["--profile", whole.to_str().expect("a UTF-8 path")]);
    assert_eq!(several, one);

    // The second profile left the first's posture standing.
    let first = resolved(&["--profile", ":registries"]);
    for kept in ["root", "rlimits", "present-as"] {
        assert_eq!(several[kept], first[kept], "{kept}");
        assert_ne!(several[kept], Value::Null, "{kept}");
    }
    assert!(several["hardening"]["seccomp-instructions"].as_u64() > Some(0));
    assert_eq!(several["env"]["FOO"], json!("bar"));
    let allowed = several["fcage"]["netstack"]["allow"]
        .as_array()
        .expect("a list");
    assert_eq!(allowed.last(), Some(&json!("example.com:443")));
    assert!(allowed.len() > 1, "{allowed:?}");
}

/// A command under `:confined` runs as the caller, over the host's tree,
/// which it cannot write.
#[test]
fn a_preset_confines_a_command() {
    if !common::require::userns() {
        return;
    }
    let out = fcage(&[
        "--profile",
        ":confined",
        "--",
        "/bin/sh",
        "-c",
        "echo \"$HOME\"; id -u; ls -A /home; touch /usr/written 2>/dev/null || echo refused",
    ]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("/tmp\n{}\nrefused\n", rustix::process::getuid().as_raw())
    );
}
