//! Integration tests for what `fcage` says about a launch before it starts it,
//! and how each way of starting one ends.
//!
//! `fcage` starts a launch five ways: a sandbox plainly, on a terminal, or held
//! at the pending seam for a network stack, and a restriction plainly or on a
//! terminal. What a build leaves unapplied is said on standard error whichever
//! of them a run takes, so each is driven here with cgroup limits it cannot
//! apply and is not required to. Each also ends the same way, as its command
//! did or with 124 at its deadline, and each is driven to both.
//!
//! The sandbox tests skip explicitly, on stderr, on a host that cannot create
//! unprivileged user namespaces, the restriction tests on a kernel that offers
//! no seccomp or no Landlock, and the network stack's on a host without
//! `/dev/net/tun`. Every
//! run is bounded, so a launch that never finishes fails its test rather than
//! hanging the suite.

use std::process::{Command, Stdio};
use std::time::Duration;

use crate::common::{self, PATIENCE, fcage_path};

/// Limits with no `--cgroup-parent` to apply them beneath, which a launch runs
/// without because they are not required.
const UNAPPLIED: [&str; 3] = ["--cgroup", "pids-max=64", "--no-cgroup-required"];

/// What `fcage` says of them.
const NOTICE: &str = "the cgroup limits are not applied";

/// Runs `fcage` with `args` and the limits above, then `-- /bin/true`, and
/// checks the run succeeded and said once that the limits are not applied.
fn assert_notice(case: &str, args: &[&str]) {
    let mut command = Command::new(fcage_path());
    command
        .args(args)
        .args(UNAPPLIED)
        .args(["--", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = common::run_bounded(&mut command, PATIENCE);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{case}: {}: {stderr}",
        output.status
    );
    assert_eq!(
        stderr.matches(NOTICE).count(),
        1,
        "{case}: the unapplied limits were not said once: {stderr:?}",
    );
}

#[test]
fn a_sandbox_says_its_limits_are_not_applied_however_it_starts() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let rootfs = rootfs.to_str().expect("a UTF-8 fixture path");
    assert_notice("plain", &["--rootfs", rootfs]);
    assert_notice("terminal", &["--rootfs", rootfs, "--terminal"]);
    if common::require::tun() {
        assert_notice(
            "pending",
            &["--rootfs", rootfs, "--netstack", "--no-resolv-conf"],
        );
    }
}

#[test]
fn a_restriction_says_its_limits_are_not_applied_however_it_starts() {
    let abi = ferroday_cage::host::landlock_abi();
    if !(common::require::seccomp()
        && common::require::landlock(abi)
        && common::require::landlock_resolve_unix(
            abi,
            ferroday_cage::host::landlock_enforces_fs(ferroday_cage::FsAccess::RESOLVE_UNIX),
        ))
    {
        return;
    }
    // A restriction with cgroup limits builds only where its command can
    // neither write the cgroup's files, call clone3, nor reach a service
    // manager's socket, required or not: the last takes the unix-socket
    // restriction, which a restriction holds by default where Landlock offers
    // it.
    let restricted = ["--restrict", "--landlock-ro", "/", "--seccomp", "curated"];
    assert_notice("plain", &restricted);
    assert_notice("terminal", &[&restricted[..], &["--terminal"]].concat());
}

#[test]
fn the_resolved_inputs_name_what_fcage_adds_around_the_sandbox() {
    // The library's resolved inputs record the sandbox; the stack, a forward,
    // the timeout and the relays are fcage's, printed as a table of its own.
    let output = common::run_bounded(
        Command::new(fcage_path())
            .args([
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
                "--",
                "/bin/true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed: toml::Table = String::from_utf8_lossy(&output.stdout)
        .parse()
        .expect("the inputs are TOML");
    let fcage = printed["fcage"].as_table().expect("an [fcage] table");
    assert_eq!(fcage["terminal"].as_bool(), Some(false));
    assert_eq!(fcage["timeout"].as_float(), Some(30.0));
    let forward = fcage["forwards"][0].as_table().expect("the forward");
    assert_eq!(forward["listen"].as_str(), Some("127.0.0.1:8080"));
    assert_eq!(forward["target"].as_str(), Some("127.0.0.1:9"));
    let allow = fcage["netstack"]["allow"]
        .as_array()
        .expect("the stack's rules");
    assert_eq!(allow[0].as_str(), Some("example.com:443"));
    // Standard input is null and the other two are pipes, so nothing is
    // relayed.
    assert_eq!(fcage["relayed"].as_array().map(Vec::len), Some(0));
}

/// The `[fcage]` table `--print-resolved` prints for `args`, then
/// `-- /bin/true`, with standard input null and the other two piped.
fn around(args: &[&str]) -> toml::Table {
    let output = common::run_bounded(
        Command::new(fcage_path())
            .arg("--print-resolved")
            .args(args)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut printed: toml::Table = String::from_utf8_lossy(&output.stdout)
        .parse()
        .expect("the inputs are TOML");
    match printed.remove("fcage") {
        Some(toml::Value::Table(table)) => table,
        other => panic!("{args:?}: no [fcage] table: {other:?}"),
    }
}

/// The keys of `table`, in order.
fn keys(table: &toml::Table) -> Vec<&str> {
    let mut keys: Vec<&str> = table.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

#[test]
fn the_resolved_inputs_name_what_fcage_adds_around_a_restriction() {
    // A restriction's table is the sandbox's, less what only a sandbox has
    // beside it: no forward, and no stack.
    let restricted = [
        "--restrict",
        "--landlock-ro",
        "/usr",
        "--timeout",
        "30",
        "--kill-after",
        "3",
    ];
    let table = around(&restricted);
    assert_eq!(
        keys(&table),
        ["forwards", "kill-after", "relayed", "terminal", "timeout"],
        "{table:?}"
    );
    assert_eq!(table["terminal"].as_bool(), Some(false));
    assert_eq!(table["timeout"].as_float(), Some(30.0));
    assert_eq!(table["kill-after"].as_float(), Some(3.0));
    assert_eq!(table["forwards"].as_array().map(Vec::len), Some(0));
    // Standard input is null and the other two are pipes, so nothing is
    // relayed.
    assert_eq!(table["relayed"].as_array().map(Vec::len), Some(0));

    // A terminal of the launch's own replaces all three streams, so none is
    // judged, and without a timeout there is no grace before a kill either.
    let table = around(&["--restrict", "--landlock-ro", "/usr", "--terminal"]);
    assert_eq!(keys(&table), ["forwards", "terminal"], "{table:?}");
    assert_eq!(table["terminal"].as_bool(), Some(true));
}

#[test]
fn a_sandbox_on_a_terminal_judges_its_streams_only_where_it_is_held() {
    // On a terminal alone, the library's terminal launch takes none of
    // fcage's streams, so none is judged.
    let table = around(&["--host-rootfs", "--terminal"]);
    assert_eq!(keys(&table), ["forwards", "terminal"], "{table:?}");
    // Held at the pending seam, the launch takes them, and on a terminal
    // relays none.
    let table = around(&[
        "--host-rootfs",
        "--terminal",
        "--forward-loopback",
        "8080",
        "127.0.0.1:9",
    ]);
    assert_eq!(
        keys(&table),
        ["forwards", "relayed", "terminal"],
        "{table:?}"
    );
    assert_eq!(table["relayed"].as_array().map(Vec::len), Some(0));
}

/// Runs `fcage` with `args`, then `--` and `command`, with standard input null
/// and the other two piped, and returns what the run did and how long it took.
fn run_timed(args: &[&str], command: &[&str]) -> (std::process::Output, Duration) {
    let started = std::time::Instant::now();
    let output = common::run_bounded(
        Command::new(fcage_path())
            .args(args)
            .arg("--")
            .args(command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    (output, started.elapsed())
}

/// A command `SIGTERM` does not end, so that only the kill after the grace
/// does.
const UNTERMINATED: [&str; 3] = ["/bin/sh", "-c", "trap '' TERM; exec sleep 30"];

/// Under `fcage`'s own grace before the kill, ten seconds, and far beyond the
/// second each run here is given.
const GRACE_KEPT: Duration = Duration::from_secs(8);

#[test]
fn a_launch_ends_as_its_command_did_or_at_its_deadline_however_it_starts() {
    // A forward holds a sandbox at the pending seam as the stack does, and
    // needs no tun device to.
    let mut ways: Vec<(&str, Vec<&str>)> = Vec::new();
    if let Some(rootfs) = common::fixture_rootfs() {
        let rootfs = rootfs.to_str().expect("a UTF-8 fixture path");
        let held = ["--forward-loopback", "4100", "127.0.0.1:9"];
        ways.push(("plain", vec!["--rootfs", rootfs]));
        ways.push(("terminal", vec!["--rootfs", rootfs, "--terminal"]));
        ways.push(("pending", [&["--rootfs", rootfs][..], &held].concat()));
        ways.push((
            "pending on a terminal",
            [&["--rootfs", rootfs, "--terminal"][..], &held].concat(),
        ));
    }
    if common::require::seccomp() {
        let restricted = [common::restrict(), &["--seccomp", "curated"]].concat();
        ways.push(("restricted", restricted.clone()));
        ways.push((
            "restricted on a terminal",
            [&restricted[..], &["--terminal"]].concat(),
        ));
    }
    for (case, args) in ways {
        let (output, _) = run_timed(&args, &["/bin/sh", "-c", "exit 7"]);
        assert_eq!(
            output.status.code(),
            Some(7),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // The deadline is the run's: 124 once it passes, and the kill
        // follows --kill-after rather than fcage's own grace.
        let deadline = [&args[..], &["--timeout", "0.2", "--kill-after", "1"]].concat();
        let (output, took) = run_timed(&deadline, &UNTERMINATED);
        assert_eq!(
            output.status.code(),
            Some(124),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            took < GRACE_KEPT,
            "{case}: the run took {took:?}, past the grace it was given",
        );
    }
}

/// What `fcage` writes of each call the seccomp filter refuses, before the
/// call's name.
const DENIED: &str = "fcage: the seccomp filter denied";

/// Runs `fcage` with `flags`, the curated roster with its refusals reported,
/// and then `command`, and checks the run wrote a refusal of `syscall`.
fn assert_refusal_written(case: &str, flags: &[&str], command: &[&str], syscall: &str) {
    let mut invocation = Command::new(fcage_path());
    invocation
        .args(flags)
        .args(["--seccomp", "curated", "--seccomp-reports", "--"])
        .args(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = common::run_bounded(&mut invocation, PATIENCE);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let written = format!("{DENIED} {syscall} to thread ");
    assert!(
        stderr.contains(&written) && stderr.contains("EPERM"),
        "{case}: {}: {stderr:?}",
        output.status
    );
}

#[test]
fn a_sandbox_writes_its_seccomp_refusals_however_it_starts() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() {
        return;
    }
    let rootfs = rootfs.to_str().expect("a UTF-8 fixture path");
    let mount = [
        "/bin/busybox",
        "sh",
        "-c",
        "mkdir -p /mnt; mount -t tmpfs none /mnt",
    ];
    assert_refusal_written("plain", &["--rootfs", rootfs], &mount, "mount");
    assert_refusal_written(
        "terminal",
        &["--rootfs", rootfs, "--terminal"],
        &mount,
        "mount",
    );
    if common::require::tun() {
        assert_refusal_written(
            "pending",
            &["--rootfs", rootfs, "--netstack", "--no-resolv-conf"],
            &mount,
            "mount",
        );
    }
}

#[test]
fn a_restriction_writes_its_seccomp_refusals_however_it_starts() {
    if !common::require::seccomp() {
        return;
    }
    let unshare = "/usr/bin/unshare";
    if !common::require::SECCOMP.holds(
        std::path::Path::new(unshare).exists(),
        format!("no {unshare} on this host to be refused"),
    ) {
        return;
    }
    let command = [unshare, "--user", "true"];
    assert_refusal_written("plain", common::restrict(), &command, "unshare");
    assert_refusal_written(
        "terminal",
        &[common::restrict(), &["--terminal"]].concat(),
        &command,
        "unshare",
    );
}

/// The environment a launch composes follows one rule on either of `fcage`'s
/// paths: the sandbox's, built from a profile and the flags, and the
/// restriction's, built from the flags alone. The command's `TERM` is
/// `--setenv`'s, else a profile's, else the caller's own beneath the base
/// environment, else absent, and the rest of the environment does not move
/// with it. The caller's `TERM` is set, or removed, in `fcage`'s own
/// environment, which is where both paths read it.
#[test]
fn a_launch_composes_its_term_by_one_rule_on_either_path() {
    let dir = common::scratch_dir("fcage-composed-term");
    let profile = dir.join("profile.toml");
    std::fs::write(
        &profile,
        "host-rootfs = true\n\n[env]\nTERM = \"from-profile\"\n",
    )
    .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");

    // The composed environment `--print-resolved` reports for `args`, with
    // the caller's TERM `host`, as its TERM and everything else.
    let composed = |host: Option<&str>, args: &[String]| {
        let mut command = Command::new(fcage_path());
        command
            .arg("--print-resolved")
            .args(args)
            .args(["--", "/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match host {
            Some(term) => command.env("TERM", term),
            None => command.env_remove("TERM"),
        };
        let output = common::run_bounded(&mut command, PATIENCE);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed: toml::Table = String::from_utf8_lossy(&output.stdout)
            .parse()
            .expect("the inputs are TOML");
        let mut env = printed
            .get("env")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let term = env
            .remove("TERM")
            .map(|value| value.as_str().expect("a TERM of text").to_string());
        (term, env)
    };

    let owned = |words: &[&str]| words.iter().map(|word| word.to_string()).collect();
    let mut paths: Vec<(&str, Vec<String>)> = vec![
        ("a sandbox", owned(&["--host-rootfs"])),
        ("a sandbox from a profile", owned(&["--profile", profile])),
    ];
    if common::require::landlock(ferroday_cage::host::landlock_abi()) {
        paths.push((
            "a restriction",
            owned(&["--restrict", "--landlock-ro", "/"]),
        ));
    }
    for (path, chosen) in &paths {
        let profiled = chosen[0] == "--profile";
        for base in [true, false] {
            let mut fixed = chosen.clone();
            if !base {
                fixed.push("--no-base-env".to_string());
            }
            let (_, unnamed) = composed(None, &fixed);
            for host in [Some("from-host"), None] {
                for setenv in [Some("from-setenv"), None] {
                    let case = format!("{path}, base {base}, host {host:?}, setenv {setenv:?}");
                    let mut args = fixed.clone();
                    if let Some(value) = setenv {
                        args.extend(owned(&["--setenv", "TERM", value]));
                    }
                    let fallback = match profiled {
                        true => Some("from-profile"),
                        false => host.filter(|_| base),
                    };
                    let (term, rest) = composed(host, &args);
                    assert_eq!(term.as_deref(), setenv.or(fallback), "{case}");
                    assert_eq!(rest, unnamed, "{case}: the rest of the environment");
                }
            }
        }
    }
}

#[test]
fn a_document_without_end_is_refused_by_its_path_and_the_bound() {
    // What a document is read for is said with it: the profile, the plan a
    // bootstrap installs, the pin it holds versions to.
    let root = common::scratch_dir("fcage-launch-endless").join("root");
    let root = root.to_str().expect("a UTF-8 scratch path");
    let cases: [&[&str]; 4] = [
        &["--profile", "/dev/zero"],
        &[
            "--provision-debian",
            "trixie",
            "--rootfs",
            root,
            "--debian-plan",
            "/dev/zero",
        ],
        &[
            "--provision-alpine",
            "v3.24",
            "--rootfs",
            root,
            "--alpine-pin",
            "/dev/zero",
        ],
        &[
            "--provision-gentoo",
            "amd64",
            "--gentoo-variant",
            "openrc",
            "--rootfs",
            root,
            "--gentoo-plan",
            "/dev/zero",
        ],
    ];
    for args in cases {
        let output = common::run_bounded(
            Command::new(fcage_path())
                .args(args)
                .args(["--", "/bin/true"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            PATIENCE,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{args:?}: {stderr}");
        assert!(
            stderr.contains("/dev/zero: it holds more than 16 MiB"),
            "{args:?}: {stderr}"
        );
    }
}

/// A root that is the host's own under another path, a bind mount of `/`, is
/// refused as the host's root is, by the directory it is rather than its path.
/// The bind is made in a user and mount namespace of the test's own, which
/// `unshare` gives it.
#[test]
fn a_bind_of_the_host_root_is_refused_as_the_host_root() {
    if !common::require::userns() {
        return;
    }
    let unshare = "/usr/bin/unshare";
    if !common::require::USERNS.holds(
        std::path::Path::new(unshare).exists(),
        format_args!("no {unshare} on this host"),
    ) {
        return;
    }
    let dir = common::scratch_dir("fcage-host-root-alias");
    let alias = dir.join("alias");
    std::fs::create_dir(&alias).expect("the mount point is made");
    let output = common::run_bounded(
        Command::new(unshare)
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg("mount --rbind / \"$1\" && exec \"$2\" --rootfs \"$1\" -- /bin/true")
            .arg("sh")
            .arg(&alias)
            .arg(fcage_path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("the host root directory cannot be the rootfs"),
        "{stderr}"
    );
}
