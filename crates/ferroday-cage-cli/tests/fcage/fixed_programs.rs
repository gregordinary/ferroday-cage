//! Integration tests for the library's `examples/fixed-programs.toml`: that a
//! launch as its header gives it reads the input and writes the output, and
//! executes the root's programs and nothing put where the command can write.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::common::{self, fcage};

/// The profile, as the library ships it.
const PROFILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ferroday-cage/examples/fixed-programs.toml"
);

/// What the command does with the job, one line of output for each outcome.
///
/// BusyBox is copied to each place that takes a program, under the name of the
/// applet it is then to run, and to one that takes none.
const WORK: &str = r#"
tr a-z A-Z < /job/input > /job/output && echo converted
for place in /job /tmp /dev/shm; do
    cp /bin/busybox "$place/true" && chmod 755 "$place/true" || echo "no copy in $place"
    if "$place/true" 2>/dev/null; then echo "ran $place/true"; fi
    rm -f "$place/true"
done
if /job/planted 2>/dev/null; then echo "ran /job/planted"; fi
if cp /bin/busybox /etc/program 2>/dev/null; then echo "wrote the root"; fi
if dd if=/dev/zero of=/tmp/fill bs=1M count=257 2>/dev/null; then echo "filled /tmp"; fi
if wget -T 5 http://127.0.0.1:9/ 2>&1 | grep -q refused; then echo "reached the loopback"; fi
echo done
"#;

/// Runs [`WORK`] over the job in `job`, with `profile` before the root and the
/// bind, and gives its lines.
fn work(profile: &[&str], rootfs: &Path, job: &Path) -> Vec<String> {
    let mut args = profile.to_vec();
    args.extend(["--rootfs", rootfs.to_str().expect("a UTF-8 fixture path")]);
    args.extend(["--bind", job.to_str().expect("a UTF-8 path"), "/job"]);
    args.extend(["--", "/bin/sh", "-c", WORK]);
    let out = fcage(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}: {stderr}", out.status);
    String::from_utf8(out.stdout)
        .expect("UTF-8 output")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The profile's launch converts the job's input, and runs neither a program the
/// command wrote nor one that came with the job. It fills `/tmp` no further than
/// its size and reaches no loopback. A launch without the profile does each of
/// these, so it is the profile that refuses.
#[test]
fn the_profile_runs_the_root_s_programs_and_none_from_the_job() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() {
        return;
    }
    let job = common::scratch_dir("fcage-fixed-programs");
    std::fs::write(job.join("input"), "report\n").expect("the input is written");
    let planted = job.join("planted");
    std::fs::write(&planted, "#!/bin/sh\nexit 0\n").expect("a program with the job");
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755))
        .expect("it is executable");

    let held = work(&["--profile", PROFILE], rootfs, &job);
    assert_eq!(held, ["converted", "done"]);
    let output = std::fs::read_to_string(job.join("output")).expect("the output");
    assert_eq!(output, "REPORT\n");

    // The header's other way to pass the input: read-only beside the job, where
    // the file is read and does not run either.
    let out = fcage(&[
        "--profile",
        PROFILE,
        "--rootfs",
        rootfs.to_str().expect("a UTF-8 path"),
        "--bind",
        job.to_str().expect("a UTF-8 path"),
        "/job",
        "--ro-bind-noexec",
        planted.to_str().expect("a UTF-8 path"),
        "/in/planted",
        "--",
        "/bin/sh",
        "-c",
        "head -n 1 /in/planted; /in/planted 2>/dev/null || echo refused; \
         (echo x > /in/planted) 2>/dev/null || echo kept",
    ]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "#!/bin/sh\nrefused\nkept\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let open = work(&["--read-only-rootfs"], rootfs, &job);
    for way in [
        "ran /job/true",
        "ran /tmp/true",
        "ran /dev/shm/true",
        "ran /job/planted",
        "filled /tmp",
        "reached the loopback",
    ] {
        assert!(open.iter().any(|line| line == way), "{way}: {open:?}");
    }
}
