//! Integration tests for a launch that AppArmor refuses something, which the
//! launch's error names.
//!
//! - A profile in enforce mode that refuses a mount the launch makes, as a
//!   container runtime's default profile refuses every one. [`PROFILE`] names
//!   it, loaded beforehand: `tests/fixtures/apparmor/refuses-mounts`, as CI
//!   loads it, or any profile in enforce mode that allows a user namespace and
//!   refuses a mount a launch makes.
//! - AppArmor's restriction of unprivileged user namespaces, which moves a
//!   program no profile exempts into a profile that refuses it every
//!   capability in the user namespace it creates. Its tests run where the
//!   restriction applies to this test binary, and [`USERNS_PROFILE`] names a
//!   loaded profile that exempts a program from it:
//!   `tests/fixtures/apparmor/grants-userns`, as CI loads it.
//!
//! - The profile template for a program that links the library,
//!   `apparmor/template`, which exempts the program from that restriction and
//!   confines the commands it runs. A profile attaches to a program by its
//!   path, so its tests run a copy of this test binary that only root can
//!   write, which [`PROFILED_COPY`] names, with an instance of the template
//!   loaded for it. `fcage`'s suite holds the template's rules to those of
//!   `fcage`'s own profile and tests them at length; the tests here show that
//!   an instance of the template, attached to a program that links the
//!   library, exempts and confines as that profile does.
//!
//! A test that needs a profile runs this test binary again under it, through
//! `aa-exec` or by the copy's path, as the probe that reports what the launch
//! did.

mod common;

use std::process::Command;
use std::time::Duration;

use common::probe;
use ferroday_cage::host::{self, Confinement, UsernsBlocker};
use ferroday_cage::{Error, ErrorChain, IdentityMap};

/// Names the loaded profile that refuses a mount, which the probe runs under.
const PROFILE: &str = "FERRODAY_CAGE_APPARMOR_PROFILE";

/// Names the loaded profile that grants user namespaces, which the probe runs
/// under.
const USERNS_PROFILE: &str = "FERRODAY_CAGE_USERNS_PROFILE";

/// Names a copy of this test binary that only root can write, which a loaded
/// instance of the profile template attaches to.
const PROFILED_COPY: &str = "FERRODAY_CAGE_PROFILED_TEST_BINARY";

/// Set under a profile to make the probe test probe rather than return.
const PROBE: &str = "FERRODAY_CAGE_TEST_APPARMOR_PROBE";

/// Set for the copy the template attaches to, to make its probe test probe
/// rather than return.
const TEMPLATE_PROBE: &str = "FERRODAY_CAGE_TEST_TEMPLATE_PROBE";

/// How long the probe may take: one launch.
const PATIENCE: Duration = Duration::from_secs(60);

/// Launches a sandbox under the profile and reports what the launch did, on
/// lines the outer test reads: the user namespace blocker the host probe names,
/// then a refusal's fields and the message, or whether the command succeeded.
#[test]
fn probe_launch() {
    if probe::asked(PROBE).is_none() {
        return;
    }
    probe::report("blocker", format_args!("{:?}", host::userns_blocker()));
    let outcome = common::host_userland()
        .command("/bin/true")
        .build()
        .expect("a valid sandbox configuration")
        .run();
    match outcome {
        Err(err) => {
            if let Error::MountRefused {
                step, confinement, ..
            } = &err
            {
                match confinement {
                    Confinement::AppArmor { profile, mode, .. } => {
                        probe::report("refused", format_args!("{step:?} {profile} {mode}"));
                    }
                    other => probe::report("refused", format_args!("{step:?} {other:?}")),
                }
            }
            probe::report("message", ErrorChain::new(&err));
        }
        Ok(status) => probe::report("ran", status.success()),
    }
    probe::done();
}

/// Launches sandboxes from a program the profile template attaches to, and
/// reports on lines the outer tests read: the profile this process runs under,
/// the user namespace blocker the host probe names, then what a command of
/// each launch exited with and printed.
///
/// The commands run without the mount filter, which refuses a mount and a
/// namespace by seccomp, so a refusal here is the profile's.
#[test]
fn probe_template() {
    if probe::asked(TEMPLATE_PROBE).is_none() {
        return;
    }
    match host::confinement() {
        Some(Confinement::AppArmor { profile, mode, .. }) => {
            probe::report("confined", format_args!("{profile} {mode}"))
        }
        other => probe::report("confined", format_args!("{other:?}")),
    }
    probe::report("blocker", format_args!("{:?}", host::userns_blocker()));
    let command = |map: IdentityMap, script: &str| -> String {
        let output = common::host_userland()
            .mount_filter(false)
            .identity_map(map)
            .command("/bin/sh")
            .args(["-c", script])
            .build()
            .expect("a valid sandbox configuration")
            .output();
        match output {
            Ok(output) => format!(
                "{:?} {}{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim_end(),
                String::from_utf8_lossy(&output.stderr).trim_end(),
            )
            .replace('\n', " "),
            Err(err) => format!("failed {}", ErrorChain::new(&err)),
        }
    };
    probe::report(
        "label",
        command(IdentityMap::default(), "cat /proc/self/attr/current"),
    );
    probe::report(
        "namespace",
        command(IdentityMap::default(), "unshare --user /bin/true"),
    );
    probe::report(
        "mount",
        command(IdentityMap::default(), "mount -t tmpfs none /tmp"),
    );
    // `unshare` at the path of one of the shadow suite's helpers, run as the
    // command itself, which the launch executes under the program's profile
    // alone.
    let at_helper = common::host_userland()
        .mount_filter(false)
        .bind_ro("/usr/bin/unshare", "/usr/bin/newuidmap")
        .command("/usr/bin/newuidmap")
        .args(["--user", "/bin/true"])
        .build()
        .expect("a valid sandbox configuration")
        .output();
    probe::report(
        "helper",
        match at_helper {
            Ok(output) => format!(
                "{:?} {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim_end()
            )
            .replace('\n', " "),
            Err(err) => format!("failed {}", ErrorChain::new(&err)),
        },
    );
    if host::range_map_blocker().is_none() {
        probe::report(
            "owner",
            command(
                IdentityMap::Subordinate,
                "touch /tmp/file && chown 1:1 /tmp/file && stat -c %u:%g /tmp/file",
            ),
        );
    }
    probe::done();
}

/// Runs `command`, a probe test of this test binary under `what`, and returns
/// what it reported.
#[track_caller]
fn probed(command: &mut Command, what: &str) -> probe::Outcomes {
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let output = common::run_bounded(command, PATIENCE);
    probe::outcomes_of(&output, what)
}

/// Runs [`probe_launch`] under the loaded profile `profile`, and returns what
/// it printed.
#[track_caller]
fn probe_under(profile: &str) -> probe::Outcomes {
    let exe = std::env::current_exe().expect("the test binary has a path");
    probed(
        Command::new("aa-exec")
            .args(["-p", profile, "--"])
            .arg(exe)
            .args(common::rerun_args(&common::test_name!(probe_launch)))
            .env(PROBE, "1"),
        &format!("the profile {profile:?}"),
    )
}

/// Runs [`probe_template`] in the copy of this test binary that an instance of
/// the profile template attaches to, and returns what it printed, or `None`
/// where [`PROFILED_COPY`] names no copy and the skip says so.
#[track_caller]
fn probe_template_in_the_copy() -> Option<probe::Outcomes> {
    let Some(copy) = std::env::var_os(PROFILED_COPY).filter(|path| !path.is_empty()) else {
        common::require::PROFILED_TEST_BINARY.skip(format!(
            "{PROFILED_COPY} names no copy of this test binary under the profile template"
        ));
        return None;
    };
    Some(probed(
        Command::new(&copy)
            .args(common::rerun_args(&common::test_name!(probe_template)))
            .env(TEMPLATE_PROBE, "1"),
        &format!("the profile template, as {}", copy.display()),
    ))
}

/// A launch under a profile that refuses one of its mounts fails naming the
/// profile and its mode, in place of a bare `EACCES` at the step.
///
/// So it does where AppArmor's restriction of unprivileged user namespaces
/// applies to this test binary, which the profile the probe runs under, in
/// enforce mode, takes it out of: the profile's refusal is the one named, not
/// the restriction.
#[test]
fn a_mount_the_confining_profile_refuses_names_the_profile() {
    let Some(profile) = std::env::var(PROFILE).ok().filter(|name| !name.is_empty()) else {
        common::require::APPARMOR.skip(format!("{PROFILE} names no loaded AppArmor profile"));
        return;
    };
    if !common::require::userns_restricted() && !common::require::userns() {
        return;
    }
    let probed = probe_under(&profile);
    let refused = probed.get("refused");
    let (step, named) = refused
        .split_once(' ')
        .unwrap_or_else(|| panic!("a refusal names its step: {refused}"));
    let (label, mode) = named
        .rsplit_once(' ')
        .unwrap_or_else(|| panic!("a refusal names a mode: {named}"));
    // The label is the profile, or a stack holding it where the process that
    // ran the probe was confined already, as a CI runner's job can be: the
    // kernel joins a stack's names with `//&`, and the refusal names the label
    // as the kernel writes it.
    assert!(
        label.split("//&").any(|name| name == profile),
        "the refusal names the profile the launch ran under, at {step}: {label}",
    );
    assert_eq!(mode, "enforce", "at {step}");
    let message = probed.get("message");
    assert!(
        message.contains(&format!("the AppArmor profile {label:?} in enforce mode")),
        "{message}"
    );
    assert!(
        message.ends_with("Permission denied (os error 13)"),
        "the kernel's EACCES is the cause: {message}"
    );
}

/// A launch that AppArmor's restriction of unprivileged user namespaces stops
/// fails naming the restriction, in place of a bare refusal at its first step
/// that uses a capability in the user namespace it created.
#[test]
fn a_launch_the_user_namespace_restriction_stops_names_it() {
    if !common::require::userns_restriction() {
        return;
    }
    let error = common::host_userland()
        .command("/bin/true")
        .build()
        .expect("a valid sandbox configuration")
        .run()
        .expect_err("the restriction stops the launch");
    assert!(
        matches!(
            error,
            Error::UsernsUnavailable {
                blocker: Some(UsernsBlocker::ApparmorRestrictsUnprivilegedUserns),
                ..
            }
        ),
        "{error:?}"
    );
    let message = ErrorChain::new(&error).to_string();
    assert!(
        message.contains("kernel.apparmor_restrict_unprivileged_userns"),
        "{message}"
    );
}

/// A program whose AppArmor profile grants user namespaces is exempt from the
/// restriction: under the profile the host probe names no blocker, and a launch
/// runs its command.
#[test]
fn a_profile_granting_user_namespaces_lifts_the_user_namespace_restriction() {
    let Some(profile) = std::env::var(USERNS_PROFILE)
        .ok()
        .filter(|name| !name.is_empty())
    else {
        common::require::USERNS_RESTRICTION
            .skip(format!("{USERNS_PROFILE} names no loaded AppArmor profile"));
        return;
    };
    // Where the restriction does not apply to this test binary, nothing shows
    // what a profile lifts.
    if !common::require::userns_restriction() {
        return;
    }
    let probed = probe_under(&profile);
    assert_eq!(probed.get("blocker"), "None", "{probed:?}");
    assert_eq!(probed.get("ran"), "true", "{probed:?}");
}

/// A program that links the library, at a path an instance of the profile
/// template attaches to, runs under that profile in enforce mode. It is exempt
/// from the restriction of unprivileged user namespaces, and a command it
/// launches runs under the profile and its child together, which refuse the
/// command a user namespace of its own and a mount.
#[test]
fn a_program_under_the_template_profile_launches_and_its_commands_are_held() {
    let Some(probed) = probe_template_in_the_copy() else {
        return;
    };
    let confined = probed.get("confined");
    let (profile, mode) = confined
        .rsplit_once(' ')
        .unwrap_or_else(|| panic!("the copy runs under no profile: {confined}"));
    assert_eq!(mode, "enforce", "{probed:?}");
    assert_eq!(probed.get("blocker"), "None", "{probed:?}");
    assert_eq!(
        probed.get("label"),
        format!("Some(0) {profile}//&{profile}//command (enforce)"),
        "{probed:?}"
    );
    let namespace = probed.get("namespace");
    assert!(
        namespace.starts_with("Some(1) ") && namespace.contains("Permission denied"),
        "{probed:?}"
    );
    let mount = probed.get("mount");
    assert!(
        mount.starts_with("Some(32) ") && mount.contains("permission denied"),
        "{probed:?}"
    );
}

/// Under the template profile a range map is established, by the shadow
/// suite's helpers under the profile's child for them, and a command under the
/// map changes a file's owner, with the `chown` the command's child keeps it.
#[test]
fn a_range_mapped_command_under_the_template_profile_owns_its_files() {
    let Some(probed) = probe_template_in_the_copy() else {
        return;
    };
    if !common::require::range_map() {
        return;
    }
    assert_eq!(probed.get("owner"), "Some(0) 1:1", "{probed:?}");
}

/// A program at the path of one of the shadow suite's helpers, run as a
/// command of a program under the template profile, runs under the helpers'
/// child, which refuses it a user namespace, rather than outside the profile.
#[test]
fn a_command_at_the_path_of_a_helper_is_held_under_the_template_profile() {
    let needed = ["/usr/bin/newuidmap", "/usr/bin/unshare"];
    let present = needed
        .iter()
        .all(|tool| std::path::Path::new(tool).exists());
    let Some(probed) = probe_template_in_the_copy() else {
        return;
    };
    if !common::require::PROFILED_TEST_BINARY
        .holds(present, format_args!("this host lacks one of {needed:?}"))
    {
        return;
    }
    let helper = probed.get("helper");
    assert!(
        helper.starts_with("Some(1) ") && helper.contains("unshare failed: Permission denied"),
        "{probed:?}"
    );
}
