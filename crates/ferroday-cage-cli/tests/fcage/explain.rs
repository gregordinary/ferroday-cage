//! `--explain`: what a launch would decide about a system call or a network
//! destination, printed in place of the launch, as text and as JSON.
//!
//! The answers themselves are the library's, which its own suites hold to what
//! a launch does. These hold `fcage` to asking the launch its flags describe,
//! stack included, and to starting nothing.

use serde_json::Value;

use crate::common::fcage;

/// Runs `fcage` over the host's own root with `args`, ahead of a command that
/// would fail if it ran, and returns what it printed. The run must succeed.
#[track_caller]
fn explained(args: &[&str]) -> String {
    let mut all = vec!["--host-rootfs"];
    all.extend(args);
    all.extend(["--", "/bin/false"]);
    let output = fcage(&all);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {stderr}");
    assert_eq!(stderr, "", "{args:?}");
    String::from_utf8(output.stdout).expect("the explanation is text")
}

#[test]
fn an_explanation_is_printed_in_place_of_the_launch() {
    let printed = explained(&["--seccomp", "curated", "--explain", "syscall:mount"]);
    assert_eq!(
        printed,
        "syscall mount\n  \
         the network filter  allowed, whatever the arguments [allow_vsock: false]\n  \
         the seccomp policy  EPERM, whatever the arguments [seccomp: the curated roster's \
         entry for mount]\n  \
         verdict             refused with EPERM, by the seccomp policy\n"
    );
    // The flags decide: without the policy, nothing refuses the call.
    let open = explained(&["--explain", "syscall:mount"]);
    assert!(
        open.ends_with("verdict             not refused by the launch's filters\n"),
        "{open}"
    );
}

#[test]
fn each_query_is_answered_in_the_order_asked() {
    let printed = explained(&[
        "--explain",
        "syscall:socket,40",
        "--explain",
        "destination:tcp:192.0.2.7:443",
        "--explain",
        "syscall:socket,1",
    ]);
    let answers: Vec<&str> = printed.split("\n\n").collect();
    assert_eq!(answers.len(), 3, "{printed}");
    assert!(answers[0].starts_with("syscall socket,40\n"), "{printed}");
    assert!(
        answers[0].contains("refused with EAFNOSUPPORT"),
        "{printed}"
    );
    assert!(
        answers[1].starts_with("destination tcp:192.0.2.7:443\n"),
        "{printed}"
    );
    assert!(answers[2].starts_with("syscall socket,1\n"), "{printed}");
}

#[test]
fn a_destination_is_explained_with_the_run_s_stack_attached() {
    let to = ["--explain", "destination:tcp:192.0.2.7:443"];
    // Alone, an isolated sandbox reaches its own loopback.
    let alone = explained(&to);
    assert!(alone.ends_with("refused, by the network\n"), "{alone}");
    // With the stack the run would attach, its rules decide.
    let allowed =
        explained(&[&["--netstack", "--netstack-allow", "192.0.2.0/24"], &to[..]].concat());
    assert!(
        allowed.contains("the stack    admitted: the allow rule 192.0.2.0/24 admits it"),
        "{allowed}"
    );
    assert!(
        allowed.ends_with("not refused by the launch\n"),
        "{allowed}"
    );
    let denied = explained(&[&["--netstack", "--netstack-deny", "192.0.2.7"], &to[..]].concat());
    assert!(denied.ends_with("refused, by the stack\n"), "{denied}");
    // On the host's network the sandbox decides nothing.
    let shared = explained(&[&["--share-net"], &to[..]].concat());
    assert!(
        shared.contains("the network  is the host's own"),
        "{shared}"
    );
}

#[test]
fn a_path_is_explained_through_the_run_s_mounts() {
    // The host's root hides `/home`, and is read-only.
    let printed = explained(&["--explain", "path:/home", "--explain", "path:/usr"]);
    let answers: Vec<&str> = printed.split("\n\n").collect();
    assert_eq!(answers.len(), 2, "{printed}");
    assert!(
        answers[0].contains("leads to  hidden at /home [host_rootfs: /home]"),
        "{printed}"
    );
    assert!(
        answers[0].ends_with("refused: what the host holds there is hidden"),
        "{printed}"
    );
    assert!(
        answers[1].contains("the mount  read-only [host_rootfs: true]"),
        "{printed}"
    );
    assert!(
        answers[1].contains("verdict    a write is refused, by the mount"),
        "{printed}"
    );
    // A mount the flags add is the one in view.
    let bound = explained(&["--bind", "/usr", "/tmp/usr", "--explain", "path:/tmp/usr"]);
    assert!(
        bound.contains("/usr on the host, /tmp/usr in the sandbox [bind: /tmp/usr]"),
        "{bound}"
    );
    assert!(bound.contains("the mount  writable"), "{bound}");
}

#[test]
fn a_restriction_is_explained_as_a_sandbox_is() {
    let output = fcage(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--explain",
        "syscall:ptrace",
        "--explain",
        "destination:tcp:192.0.2.7:443",
        "--",
        "/bin/false",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let printed = String::from_utf8(output.stdout).expect("the explanation is text");
    assert!(
        printed.contains("refused with EPERM, by the seccomp policy"),
        "{printed}"
    );
    assert!(
        printed.contains("the network  is the host's own\n"),
        "{printed}"
    );
}

#[test]
fn the_explanations_are_one_json_document() {
    let printed = explained(&[
        "--seccomp",
        "curated",
        "--explain",
        "syscall:ioctl,,0x5412",
        "--explain",
        "destination:example.com",
        "--json",
    ]);
    assert_eq!(printed.lines().count(), 1, "{printed}");
    let document: Value = serde_json::from_str(&printed).expect("one JSON document");
    let explanations = document["explanations"]
        .as_array()
        .expect("a list of explanations");
    assert_eq!(explanations.len(), 2, "{printed}");

    let call = &explanations[0];
    assert_eq!(call["subject"]["syscall"]["name"], "ioctl");
    assert_eq!(
        call["subject"]["syscall"]["arguments"],
        serde_json::json!([{ "index": 1, "value": 0x5412 }])
    );
    let findings = call["findings"].as_array().expect("a list of findings");
    let policy = findings.last().expect("the policy's finding");
    assert_eq!(policy["mechanism"], "seccomp-policy");
    assert_eq!(
        policy["decision"]["syscall"]["answers"],
        serde_json::json!([{ "errno": 1 }])
    );
    assert_eq!(
        policy["settings"],
        serde_json::json!([{ "kind": "seccomp-roster", "value": "ioctl" }])
    );
    assert_eq!(
        call["verdict"],
        serde_json::json!({ "refused": { "by": findings.len() - 1 } })
    );

    let name = &explanations[1];
    assert_eq!(name["subject"]["destination"], "example.com");
    assert_eq!(name["findings"][0]["decision"]["network"], "own-loopback");
    assert_eq!(
        name["verdict"],
        serde_json::json!({ "depends": { "on": ["resolution"] } })
    );
}

#[test]
fn a_query_outside_its_grammar_is_a_usage_error() {
    for (value, said) in [
        ("mount", "names no kind"),
        ("file:/etc/passwd", "\"file\" is none"),
        ("path:etc/passwd", "is no path to explain"),
        ("syscall:nosuchcall", "names no system call"),
        ("destination:192.0.2.7", "an address needs a port"),
    ] {
        let output = fcage(&["--host-rootfs", "--explain", value, "--", "/bin/true"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{value}: {stderr}");
        assert!(stderr.contains(said), "{value}: {stderr}");
        assert!(output.stdout.is_empty(), "{value}");
    }
}
