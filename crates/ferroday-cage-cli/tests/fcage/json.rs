//! Integration tests for JSON in and out of `fcage`'s modes: a profile written
//! in JSON, and `--json` on the listings whose text is a TOML document.
//!
//! `--changes`' and `--apply-changes`' documents are tested in the `changes`
//! module, beside their text.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::process::{Command, Output, Stdio};

use crate::common::{self, PATIENCE, fcage, fcage_path};

/// What a run that succeeded printed: the TOML document it printed as JSON's
/// data, or the JSON document it printed, which is a line of its own.
fn printed(output: &Output, json: bool) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("the listing is UTF-8");
    if json {
        let line = stdout
            .strip_suffix('\n')
            .expect("the document ends its line");
        assert!(!line.contains('\n'), "one line: {stdout}");
        serde_json::from_str(line).expect("the document is JSON")
    } else {
        let table: toml::Table = stdout.parse().expect("the listing is TOML");
        serde_json::to_value(table).expect("TOML's data is JSON's")
    }
}

#[test]
fn the_host_report_in_json_is_its_toml_document() {
    let mut text = printed(&fcage(&["--host-report"]), false);
    let mut json = printed(&fcage(&["--host-report", "--json"]), true);
    // The key quota's figures move as any program of the user's makes a key, so
    // two reports need not agree on them.
    let figures = |report: &mut serde_json::Value| {
        let quota = report["key-quota"].take();
        let table = quota.as_object().expect("the quota is a table").clone();
        table
            .into_iter()
            .map(|(key, value)| (key, value.is_boolean(), value.is_u64()))
            .collect::<Vec<_>>()
    };
    let quota = figures(&mut text);
    assert_eq!(quota, figures(&mut json));
    assert!(
        quota.contains(&("available".to_string(), true, false)),
        "{quota:?}"
    );
    assert_eq!(text, json);
    assert!(json["user-namespaces"]["available"].is_boolean(), "{json}");
}

/// The report answers for where it runs: a host that offers the tun device
/// says so, and inside a sandbox, whose `/dev` holds none, it is not there.
#[test]
fn the_host_report_says_whether_the_tun_device_is_there() {
    if common::fixture_rootfs().is_none() || !common::require::tun() {
        return;
    }
    let outside = printed(&fcage(&["--host-report", "--json"]), true);
    assert_eq!(outside["tun"], serde_json::json!({ "available": true }));

    let inside = printed(
        &fcage(&[
            "--host-rootfs",
            "--ro-bind",
            fcage_path(),
            "/tmp/fcage",
            "--",
            "/tmp/fcage",
            "--host-report",
            "--json",
        ]),
        true,
    );
    assert_eq!(inside["tun"]["available"], false, "{inside}");
    let reason = inside["tun"]["reason"].as_str().expect("a reason");
    assert!(reason.starts_with("there is no /dev/net/tun"), "{reason}");
}

#[test]
fn the_resolved_inputs_in_json_are_their_toml_document() {
    let args = [
        "--print-resolved",
        "--host-rootfs",
        "--netstack",
        "--netstack-allow",
        "example.com:443",
        "--forward-loopback",
        "8080",
        "127.0.0.1:9",
        "--timeout",
        "30",
        "--setenv",
        "GREETING",
        "hello",
        "--",
        "/bin/true",
    ];
    let text = printed(&fcage(&args), false);
    let json = printed(&fcage(&[&["--json"][..], &args].concat()), true);
    assert_eq!(text, json);
    assert_eq!(json["env"]["GREETING"], "hello", "{json}");
    assert_eq!(json["fcage"]["timeout"], 30.0, "{json}");
    assert_eq!(
        json["fcage"]["netstack"]["allow"][0], "example.com:443",
        "{json}"
    );

    // A restriction's resolved inputs, the other builder.
    let args = [
        "--restrict",
        "--landlock-ro",
        "/usr",
        "--print-resolved",
        "/bin/true",
    ];
    let text = printed(&fcage(&args), false);
    let json = printed(&fcage(&[&["--json"][..], &args].concat()), true);
    assert_eq!(text, json);
}

#[test]
fn a_byte_string_is_resolved_in_json_and_refused_in_toml() {
    let dir = common::scratch_dir("fcage-resolved-bytes");
    let bound = dir.join(OsStr::from_bytes(b"d\xff"));
    std::fs::create_dir(&bound).expect("a directory whose name is not UTF-8");
    let path = bound.as_os_str();
    let args = [
        OsStr::new("--print-resolved"),
        OsStr::new("--host-rootfs"),
        OsStr::new("--bind"),
        path,
        path,
        OsStr::new("--setenv"),
        OsStr::new("A"),
        OsStr::from_bytes(b"\xff\xfe"),
        OsStr::new("--setenv"),
        OsStr::new("B"),
        OsStr::new("text"),
        OsStr::new("/bin/true"),
    ];
    let json = printed(&fcage(&[&[OsStr::new("--json")][..], &args].concat()), true);
    assert_eq!(json["env"]["A"]["base64"], "//4=", "{json}");
    assert_eq!(json["env"]["B"], "text", "{json}");
    let bind = json["mounts"]
        .as_array()
        .expect("the mounts")
        .iter()
        .find(|mount| mount["target"].is_object())
        .expect("the bind's target is a byte string");
    assert_eq!(bind["kind"], "bind", "{json}");
    assert_eq!(bind["source"], bind["target"], "{json}");
    assert!(bind["source"]["base64"].is_string(), "{json}");

    // TOML has no form for one, so the document is refused rather than
    // printed with another path in its place.
    let output = fcage(&args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        stderr.contains("is not; --json writes it in base64"),
        "{stderr}"
    );
}

#[test]
fn a_json_profile_through_a_descriptor_resolves_as_its_toml_twin_does() {
    let dir = common::scratch_dir("fcage-json-profile");
    let toml_profile = dir.join("profile.toml");
    std::fs::write(
        &toml_profile,
        "host-rootfs = true\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"exit 3\"]\n\
         hostname = \"twin\"\n\n[env]\nGREETING = \"hello\"\n\n\
         [netstack]\nallow = [\"example.com:443\"]\n",
    )
    .expect("the profile is written");
    let toml_profile = toml_profile.to_str().expect("a UTF-8 scratch path");
    let from_toml = printed(
        &fcage(&[
            "--profile",
            toml_profile,
            "--netstack",
            "--print-resolved",
            "--json",
        ]),
        true,
    );

    // The shell hands fcage the profile on descriptor 3, from a pipe, so
    // there is no file to name.
    let json_profile = r#"{"host-rootfs": true, "command": "/bin/sh", "args": ["-c", "exit 3"],
        "hostname": "twin", "env": {"GREETING": "hello"},
        "netstack": {"allow": ["example.com:443"]}}"#;
    let script = format!(
        "exec {fcage} --profile /dev/fd/3 --netstack --print-resolved --json 3<&0 </dev/null",
        fcage = fcage_path(),
    );
    let mut child = common::spawn_grouped(
        Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().expect("the shell's input");
        stdin
            .write_all(json_profile.as_bytes())
            .expect("the profile is written");
    }
    let from_json = printed(&common::finish_bounded(child, PATIENCE), true);
    assert_eq!(from_toml, from_json);
    assert_eq!(from_json["hostname"], "twin", "{from_json}");
}
