//! Integration tests for the AppArmor profile `fcage` ships: that
//! `--apparmor-profile` prints it, that the library's template for a program
//! linking it holds the same rules, and what the profile grants, refuses and
//! holds once installed.
//!
//! The second part runs only against an installed `fcage`, which
//! `FERRODAY_CAGE_FCAGE` names: one the guide's chapter on the profile
//! installs, at a path the profile attaches to, with the profile loaded. It is
//! held to what that chapter says of it. Two of its tests run only where
//! AppArmor's restriction of unprivileged user namespaces applies to the test
//! binary, which the rest of the suite needs lifted, so they run in a run of
//! their own.
//!
//! A test of what a command may do runs the command on a root of the sandbox's
//! own that holds the host's `/usr`, and without the mount filter. A sandbox
//! over the host's root runs under Landlock, and the mount filter refuses a
//! mount and a namespace by seccomp, so with either the refusal would not be
//! the profile's to make.

use std::process::{Command, Stdio};

use serde_json::Value;

use crate::common::{self, PATIENCE, fcage, fcage_path, require};

/// The profile is printed as the repository holds it, to the byte, so the
/// file a host installs from its `fcage` compares equal to the release's.
#[test]
fn the_apparmor_profile_is_printed_as_the_repository_holds_it() {
    let held = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/apparmor/fcage"))
        .expect("the repository holds the profile");
    let output = fcage(&["--apparmor-profile"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(
        output.stdout == held,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The template the library gives a program that links it holds the rules of
/// `fcage`'s profile, each program's name apart. What this suite shows of the
/// profile, run against an installed `fcage`, therefore holds for the template.
#[test]
fn the_template_for_a_program_linking_the_library_holds_the_rules_of_the_profile() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // The rules of a file's two profiles: every line after the outer profile's
    // opening that is neither blank nor a comment, with the program's name
    // taken out.
    let rules = |file: &std::path::Path, name: &str| -> Vec<String> {
        let text = std::fs::read_to_string(file).expect("the repository holds the file");
        let rules: Vec<String> = text
            .lines()
            .skip_while(|line| !line.starts_with("profile "))
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.replace(name, "NAME"))
            .collect();
        assert!(!rules.is_empty(), "{} opens no profile", file.display());
        rules
    };
    assert_eq!(
        rules(&manifest.join("apparmor/fcage"), "fcage"),
        rules(
            &manifest.join("../ferroday-cage/apparmor/template"),
            "myprogram"
        ),
    );
}

/// The profile's name, which is the label `fcage` runs under.
const PROFILE: &str = "fcage";

/// The label of a command `fcage` runs: the profile and its child together.
const COMMAND_LABEL: &str = "fcage//&fcage//command";

/// A root of the sandbox's own holding the host's `/usr`, read-only, with the
/// links a merged `/usr` has at the root, and no mount filter.
const USERLAND: &[&str] = &[
    "--empty-rootfs",
    "--ro-bind",
    "/usr",
    "/usr",
    "--symlink",
    "usr/bin",
    "/bin",
    "--symlink",
    "usr/lib",
    "/lib",
    "--symlink",
    "usr/lib64",
    "/lib64",
    "--symlink",
    "usr/sbin",
    "/sbin",
    "--no-mount-filter",
];

/// Whether the `fcage` under test runs under the profile it ships, in enforce
/// mode, as its host report says. Where it does not, the skip says what the
/// report names instead.
#[track_caller]
fn installed() -> bool {
    let confinement = &host_report()["confinement"];
    require::INSTALLED_FCAGE.holds(
        confinement["profile"] == PROFILE && confinement["mode"] == "enforce",
        format_args!(
            "{} runs under no AppArmor profile named {PROFILE:?} in enforce mode: {confinement}",
            fcage_path()
        ),
    )
}

/// What the `fcage` under test reports of the host.
fn host_report() -> Value {
    let output = fcage(&["--host-report", "--json"]);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("the host report is JSON")
}

/// Whether the host has every one of `tools`, which a test of the installed
/// `fcage` drives.
#[track_caller]
fn tools(tools: &[&str]) -> bool {
    tools.iter().all(|tool| {
        require::INSTALLED_FCAGE.holds(
            std::path::Path::new(tool).exists(),
            format_args!("no {tool} on this host"),
        )
    })
}

/// Runs `script` as the command of `binary`, on the root [`USERLAND`] builds
/// with `settings` besides, and returns what the script exited with and
/// everything the run printed.
///
/// The shell that runs the script reports its status on a line of its own, so
/// a status is the script's and never a launch's that failed.
fn exit_of(binary: &str, settings: &[&str], script: &str) -> (i32, String) {
    let output = common::run_bounded(
        Command::new(binary)
            .args(USERLAND)
            .args(settings)
            .args(["--", "/bin/sh", "-c"])
            .arg(format!("{script}\necho \"exited $?\""))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let status = printed
        .lines()
        .find_map(|line| line.strip_prefix("exited ")?.parse().ok())
        .unwrap_or_else(|| panic!("{binary} did not run the script: {script}\n{printed}"));
    (status, printed)
}

/// Asserts that the profile refuses a command what `script` does: the script
/// fails under the `fcage` under test, saying `refusal`.
///
/// Where the test binary can build a sandbox itself, the script must also
/// succeed under the built `fcage`, which no profile attaches to. A script the
/// sandbox refuses for a reason of its own would otherwise pass for one the
/// profile refuses.
#[track_caller]
fn assert_refused(script: &str, refusal: &str) {
    let (status, printed) = exit_of(fcage_path(), &[], script);
    assert_ne!(status, 0, "the profile allowed: {script}\n{printed}");
    assert!(printed.contains(refusal), "{script}\n{printed}");
    if ferroday_cage::host::userns_blocker().is_none() {
        let (status, printed) = exit_of(common::BUILT, &[], script);
        assert_eq!(
            status, 0,
            "the script fails without the profile too: {script}\n{printed}"
        );
    }
}

/// An installed `fcage` reports the profile it runs under and a usable user
/// namespace, and its command runs under the profile and its child together,
/// as the guide's chapter prints both.
#[test]
fn a_command_of_the_installed_fcage_runs_under_both_profiles() {
    if !installed() {
        return;
    }
    let report = host_report();
    assert_eq!(report["user-namespaces"]["available"], true, "{report}");

    let output = fcage(&["--host-rootfs", "--", "/bin/cat", "/proc/self/attr/current"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{COMMAND_LABEL} (enforce)\n"),
        "{output:?}"
    );
}

/// The profile refuses a command `sys_admin`, so the command mounts nothing.
#[test]
fn the_profile_refuses_a_command_a_mount() {
    if !installed() || !tools(&["/usr/bin/mount"]) {
        return;
    }
    assert_refused("/usr/bin/mount -t tmpfs none /tmp", "permission denied");
}

/// The profile grants a command no user namespace, so the command builds no
/// sandbox of its own.
#[test]
fn the_profile_refuses_a_command_a_user_namespace() {
    if !installed() || !tools(&["/usr/bin/unshare"]) {
        return;
    }
    assert_refused("/usr/bin/unshare --user /bin/true", "Permission denied");
}

/// Every other namespace takes `sys_admin`, which the profile refuses a
/// command.
#[test]
fn the_profile_refuses_a_command_a_network_namespace() {
    if !installed() || !tools(&["/usr/bin/unshare"]) {
        return;
    }
    assert_refused(
        "/usr/bin/unshare --net /bin/true",
        "Operation not permitted",
    );
}

/// A capability the profile does not name is refused a command as the ones it
/// denies by name are: `sys_chroot` here, which a change of root directory
/// takes.
#[test]
fn the_profile_refuses_a_command_a_capability_it_does_not_name() {
    if !installed() || !tools(&["/usr/bin/python3"]) {
        return;
    }
    assert_refused(
        "/usr/bin/python3 -I -c 'import os; os.chroot(\"/usr\")'",
        "PermissionError",
    );
}

/// Neither of the two profiles a command runs under has a rule to change
/// profile by, so the command reaches neither the unconfined label nor the
/// profile `fcage` itself runs under alone.
#[test]
fn the_profile_refuses_a_command_another_profile() {
    if !installed() || !tools(&["/usr/bin/aa-exec"]) {
        return;
    }
    for profile in ["unconfined", PROFILE] {
        assert_refused(
            &format!("/usr/bin/aa-exec -p {profile} -- /bin/true"),
            "insufficient permissions to change to the profile",
        );
    }
}

/// A command keeps `dac_override`: as the sandbox's root it reads a file of its
/// own whatever the file's mode.
#[test]
fn the_profile_keeps_a_command_past_the_mode_of_its_own_file() {
    if !installed() {
        return;
    }
    let (status, printed) = exit_of(
        fcage_path(),
        &[],
        "echo kept > /tmp/file && chmod 000 /tmp/file && cat /tmp/file",
    );
    assert_eq!((status, printed.as_str()), (0, "kept\nexited 0\n"));
}

/// Under a range map a command keeps what a root userland owns files and
/// switches identities with: `chown`, and `setuid` and `setgid`. The map
/// itself is the shadow suite's helpers' to write, under the profile's child
/// for them.
#[test]
fn the_profile_keeps_a_range_mapped_command_its_files_and_identities() {
    if !installed() || !tools(&["/usr/bin/setpriv"]) || !require::range_map() {
        return;
    }
    let subordinate = &["--identity-map", "subordinate"];
    let (status, printed) = exit_of(
        fcage_path(),
        subordinate,
        "touch /tmp/file && chown 1:1 /tmp/file && stat -c %u:%g /tmp/file",
    );
    assert_eq!((status, printed.as_str()), (0, "1:1\nexited 0\n"));
    let (status, printed) = exit_of(
        fcage_path(),
        subordinate,
        "/usr/bin/setpriv --reuid 1 --regid 1 --clear-groups /usr/bin/id -u",
    );
    assert_eq!((status, printed.as_str()), (0, "1\nexited 0\n"));
}

/// A program at the path of one of the shadow suite's helpers, run as the
/// command, runs under the helpers' child profile, which holds what writing an
/// identity map takes, rather than outside the profile: `unshare` put at
/// either path is refused the user namespace it creates.
///
/// AppArmor names a program by its path in the mount namespace that executes
/// it, so the rule that sends the host's helpers to their child matches a
/// program at the same path in the sandbox's root. The program is the first
/// the launch executes, which runs under `fcage` alone, not yet under the
/// command's child.
#[test]
fn a_command_at_the_path_of_a_helper_runs_under_the_helpers_profile() {
    let helpers = ["/usr/bin/newuidmap", "/usr/bin/newgidmap"];
    if !installed() || !tools(&["/usr/bin/unshare"]) || !tools(&helpers) {
        return;
    }
    for helper in helpers {
        let run = |binary: &str| {
            common::run_bounded(
                Command::new(binary)
                    .args(USERLAND)
                    .args(["--ro-bind", "/usr/bin/unshare", helper])
                    .args(["--", helper, "--user", "/bin/true"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
                PATIENCE,
            )
        };
        let output = run(fcage_path());
        assert_eq!(output.status.code(), Some(1), "{helper}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unshare failed: Permission denied"),
            "{helper}: {output:?}"
        );
        if ferroday_cage::host::userns_blocker().is_none() {
            let output = run(common::BUILT);
            assert!(
                output.status.success(),
                "the program fails at {helper} without the profile too: {output:?}"
            );
        }
    }
}

/// A restriction runs under the profile only with a Landlock domain, which
/// keeps its command from tracing the user's other `fcage` processes and
/// reading their files: those share its user namespace and run under the
/// profile's grant. One with no grant, no scope and no unix-socket restriction
/// is refused, and a grant gives it one.
#[test]
fn the_installed_fcage_runs_a_restriction_only_with_a_landlock_domain() {
    if !installed() || !common::require::seccomp() {
        return;
    }
    let unscoped = [
        "--restrict",
        "--seccomp",
        "curated",
        "--landlock-scope",
        "",
        "--no-landlock-resolve-unix",
    ];
    let output = fcage(&[&unscoped[..], &["--", "/bin/true"]].concat());
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(
            "under the AppArmor profile \"fcage\", a restriction needs a Landlock domain"
        ),
        "{output:?}"
    );

    let output = fcage(&[&unscoped[..], &["--landlock-ro", "/", "--", "/bin/true"]].concat());
    assert!(output.status.success(), "{output:?}");
}

/// The installed `fcage` names no ELF interpreter, so the kernel runs no
/// loader for it, and the loader's variables, `LD_PRELOAD` among them, bring no
/// code of a user's own under the profile.
///
/// The `musl-build` example reads the same header for the report it prints.
/// An example stands alone, so this reads it again: the program headers of a
/// 64-bit little-endian ELF file, for one of type `PT_INTERP`.
#[test]
fn the_installed_fcage_names_no_interpreter() {
    if !installed() {
        return;
    }
    const PT_INTERP: u64 = 3;
    let elf = std::fs::read(fcage_path()).expect("the installed fcage is readable");
    assert_eq!(elf[..6], [0x7f, b'E', b'L', b'F', 2, 1], "{}", fcage_path());
    let field = |offset: usize, width: usize| {
        let mut value = [0u8; 8];
        value[..width].copy_from_slice(&elf[offset..offset + width]);
        u64::from_le_bytes(value) as usize
    };
    // e_phoff, e_phentsize and e_phnum, then each header's p_type.
    let (table, entry_size, entries) = (field(0x20, 8), field(0x36, 2), field(0x38, 2));
    assert!(entries > 0, "{} has no program headers", fcage_path());
    for entry in 0..entries {
        assert_ne!(
            field(table + entry * entry_size, 4) as u64,
            PT_INTERP,
            "{} names an interpreter",
            fcage_path()
        );
    }
}

/// The installed `fcage` reports its install as the guide's steps leave it: the
/// profile in force, the installed file the one it prints, a binary linked
/// statically against musl at paths only root can write, and its commands
/// held. Whether a user's other programs are kept off
/// the profile turns on two settings the steps leave to the host, which the
/// report weighs as this test reads them.
#[test]
fn the_installed_fcage_reports_its_install() {
    if !installed() {
        return;
    }
    let report = &host_report()["apparmor-profile"];
    assert_eq!(report["binary"], fcage_path(), "{report}");
    assert_eq!(report["in-force"], true, "{report}");
    assert_eq!(report["installed-file"], "current", "{report}");
    assert_eq!(report["statically-linked"], true, "{report}");
    assert_eq!(report["c-library"], "musl", "{report}");
    assert_eq!(
        report["writable-by-others"],
        serde_json::json!([]),
        "{report}"
    );
    assert!(
        !report["other-installed"]
            .as_array()
            .expect("a list")
            .iter()
            .any(|path| path == fcage_path()),
        "{report}"
    );
    assert_eq!(report["commands-held"]["verdict"], "holds", "{report}");

    use ferroday_cage::host::{self, SysctlReading};
    let unconfined = host::apparmor_unconfined_restriction();
    let scope = host::ptrace_scope();
    assert_eq!(report["ptrace-scope"].as_i64(), scope.value(), "{report}");
    let open = matches!(scope, SysctlReading::Value(0 | 1) | SysctlReading::Absent)
        || matches!(unconfined, SysctlReading::Value(0) | SysctlReading::Absent);
    let expected = if open {
        "fails"
    } else if unconfined.value().is_none() {
        "unknown"
    } else {
        "holds"
    };
    assert_eq!(
        report["other-code-kept-off"]["verdict"], expected,
        "{unconfined:?}, {scope:?}: {report}"
    );
}

/// The `fcage` built with the suite runs under no profile, so its report
/// holds none of its commands, and leaves the install it would weigh to the
/// installed binary.
#[test]
fn a_built_fcage_reports_the_profile_not_in_force() {
    let output = common::run_bounded(
        Command::new(common::BUILT)
            .args(["--host-report", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("the host report is JSON");
    let report = &report["apparmor-profile"];
    assert_eq!(report["in-force"], false, "{report}");
    assert_eq!(report["commands-held"]["verdict"], "fails", "{report}");
    assert_eq!(
        report["other-code-kept-off"]["verdict"], "unknown",
        "{report}"
    );
}

/// An `fcage` whose path another file now stands at says of that file the one
/// thing: it is an `fcage` other than the one running, and it is the one to run.
///
/// The path the kernel names the running binary by still leads somewhere, to a
/// file mounted over it since, so only the binary itself tells the two apart.
#[test]
fn a_file_mounted_over_the_running_fcage_is_another_fcage() {
    let needed = ["/usr/bin/unshare", "/usr/bin/mount", "/usr/local/bin"];
    if !require::userns() || !tools(&needed) {
        return;
    }
    let script = r#"
        mount -t tmpfs tmpfs /usr/local/bin && : > /usr/local/bin/fcage &&
        mount --bind "$1" /usr/local/bin/fcage && exec 3< /usr/local/bin/fcage &&
        mount --bind /bin/true /usr/local/bin/fcage && exec /proc/self/fd/3 --host-report --json
    "#;
    let output = common::run_bounded(
        Command::new("/usr/bin/unshare")
            .args(["--user", "--map-root-user", "--mount", "/bin/sh", "-c"])
            .args([script, "sh", common::BUILT])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("the host report is JSON");
    let report = &report["apparmor-profile"];
    let path = "/usr/local/bin/fcage";
    assert_eq!(report["binary"], path, "{report}");
    let others = report["other-installed"].as_array().expect("a list");
    assert!(others.iter().any(|other| other == path), "{report}");
    // What it says to do, where no other profile confines the test binary.
    let held = report["commands-held"].to_string();
    assert!(!held.contains("is not loaded for it"), "{held}");
    if held.contains("under no AppArmor profile") {
        assert!(held.contains("attaches to: run that one"), "{held}");
    }
}

/// An `fcage` that runs as a command of the installed one is under the child
/// profile, which refuses it the user namespace its launch begins with, and
/// it names that profile rather than leaving the refusal unattributed.
#[test]
fn a_nested_fcage_names_the_profile_that_refused_it() {
    if !installed() {
        return;
    }
    let (status, printed) = exit_of(
        fcage_path(),
        &[],
        &format!("{} --empty-rootfs -- /bin/true", fcage_path()),
    );
    assert_eq!(status, 125, "{printed}");
    assert!(
        printed.contains(
            "this fcage runs as a command of an installed fcage, and the AppArmor profile \
             fcage//command refuses a command a user namespace of its own"
        ),
        "{printed}"
    );
}

/// Where the restriction stops the `fcage` built with the suite, the failure
/// names the installed one, which its profile exempts.
#[test]
fn the_built_fcage_names_the_installed_one_where_the_restriction_stops_it() {
    if !installed() || !require::userns_restriction() {
        return;
    }
    let output = common::run_bounded(
        Command::new(common::BUILT)
            .args(["--host-rootfs", "--", "/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    );
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "the fcage at {} is the one the profile attaches to: run that one",
            fcage_path()
        )),
        "{stderr}"
    );
}

/// Where AppArmor's restriction of unprivileged user namespaces stops the test
/// binary, as it stops every program no profile exempts, the installed `fcage`
/// launches: its profile is what exempts it.
#[test]
fn the_installed_fcage_launches_where_the_restriction_stops_other_programs() {
    if !installed() || !require::userns_restriction() {
        return;
    }
    let output = fcage(&["--host-rootfs", "--", "/bin/echo", "the command ran"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "the command ran\n");
}

/// `aa-exec` does not bring a user's own program under the profile's grant.
/// Under `kernel.apparmor_restrict_unprivileged_unconfined`, which the guide's
/// steps set, it gives the program the profile and the unconfined label
/// together, and the restriction applies to that as it does to the unconfined
/// label alone: the program maps no identity in a user namespace it creates.
#[test]
fn aa_exec_into_the_profile_leaves_the_restriction_in_force() {
    let needed = ["/usr/bin/aa-exec", "/usr/bin/unshare"];
    if !installed() || !tools(&needed) || !require::userns_restriction() {
        return;
    }
    let under_the_profile = |command: &[&str]| {
        common::run_bounded(
            Command::new("/usr/bin/aa-exec")
                .args(["-p", PROFILE, "--"])
                .args(command)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            PATIENCE,
        )
    };
    let output = under_the_profile(&["/bin/cat", "/proc/self/attr/current"]);
    assert!(output.status.success(), "{output:?}");
    let printed = String::from_utf8_lossy(&output.stdout);
    let label = printed
        .trim_end()
        .strip_suffix(" (enforce)")
        .unwrap_or_else(|| panic!("aa-exec gave no label in enforce mode: {printed}"));
    let mut stack: Vec<&str> = label.split("//&").collect();
    stack.sort_unstable();
    assert_eq!(
        stack,
        [PROFILE, "unconfined"],
        "aa-exec gave the profile alone, or another label: is \
         kernel.apparmor_restrict_unprivileged_unconfined set to 1?"
    );

    let output = under_the_profile(&["/usr/bin/unshare", "--user", "--map-root-user", "/bin/true"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Operation not permitted"),
        "{output:?}"
    );
}
