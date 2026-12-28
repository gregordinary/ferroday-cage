//! Integration tests for overlay-rooted cages.
//!
//! A cage rooted on an overlay sees a merged view of a read-only lower and a
//! writable upper: writes land in the upper, the lower stays pristine, and
//! discarding the upper reverts the changes. These tests require unprivileged
//! user namespaces and an unprivileged-overlay-capable host and filesystem;
//! they skip explicitly when either is unavailable.

mod common;

use std::path::Path;

use ferroday_cage::{Cage, Error, Exec, ExitStatus, Overlay, SetupStep};
use rustix::io::Errno;

/// Runs `/bin/sh -c <script>` in an overlay of `lower` with writes in `upper`.
fn run(lower: &Path, upper: &Path, script: &str) -> ExitStatus {
    Cage::builder()
        .overlay_rootfs(lower, upper)
        .command("/bin/sh")
        .args(["-c", script])
        .build()
        .expect("a valid overlay cage configuration")
        .run()
        .expect("the overlay cage launches")
}

#[test]
fn writes_land_in_the_upper_and_leave_the_lower_pristine() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-basic");
    if !common::require::overlay(&dir) {
        return;
    }
    let upper = dir.join("upper");

    // The command reads a lower file (proving the merged view) and writes a
    // marker at the root, which the overlay must land in the upper.
    let status = run(
        lower,
        &upper,
        "test -e /bin/busybox && echo merged > /overlay-marker",
    );
    assert!(status.success(), "the merged view is readable and writable");

    let marker = upper.join("overlay-marker");
    assert!(marker.is_file(), "the write landed in the upper");
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "merged",
        "the upper holds the written content",
    );
    assert!(
        !lower.join("overlay-marker").exists(),
        "the lower stayed pristine",
    );
}

#[test]
fn a_read_only_overlay_root_takes_no_write() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-read-only");
    if !common::require::overlay(&dir) {
        return;
    }
    let (upper, work) = (dir.join("upper"), dir.join("work"));
    std::fs::create_dir(&work).unwrap();
    let status = Cage::builder()
        .overlay_rootfs(lower, &upper)
        .read_only_rootfs(true)
        .bind(&work, "/work")
        .command("/bin/sh")
        .args([
            "-c",
            "{ echo x > /etc/scribble; } 2>&1 | grep -q 'Read-only file system' || exit 1; \
             rm /etc/hostname 2>/dev/null && exit 2; \
             echo x > /work/made && echo x > /tmp/made || exit 3",
        ])
        .build()
        .expect("a valid overlay configuration")
        .run()
        .expect("the overlay cage launches");
    assert!(status.success(), "the overlay is not read-only: {status:?}");
    assert!(work.join("made").exists());
    // Nothing the command did reached the upper.
    assert!(!upper.join("etc/scribble").exists() && !upper.join("etc/hostname").exists());
}

#[test]
fn a_fresh_upper_is_disposable_and_a_reused_one_persists() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-dispose");
    if !common::require::overlay(&dir) {
        return;
    }

    let upper1 = dir.join("u1");
    assert!(run(lower, &upper1, "echo one > /disposable").success());

    // A fresh upper does not carry the first run's write: discarding an upper
    // reverts every change made through it.
    let upper2 = dir.join("u2");
    assert!(
        run(lower, &upper2, "test ! -e /disposable").success(),
        "a fresh upper must not see a prior upper's writes",
    );

    // The first upper still holds its write: persistence versus disposal is the
    // caller's choice of whether to reuse or discard the upper.
    assert!(
        run(lower, &upper1, "test -e /disposable").success(),
        "a reused upper carries its own prior writes",
    );
}

#[test]
fn a_delete_through_the_overlay_leaves_the_lower_untouched() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-delete");
    if !common::require::overlay(&dir) {
        return;
    }
    assert!(
        lower.join("etc/os-release").exists(),
        "the fixture carries the file the test deletes",
    );
    let upper = dir.join("upper");

    // Remove a lower file through the overlay: it disappears from the merged
    // view (recorded as a whiteout in the upper) while the lower keeps it.
    let status = run(
        lower,
        &upper,
        "rm /etc/os-release && test ! -e /etc/os-release",
    );
    assert!(status.success(), "a lower file deletes through the overlay");
    assert!(
        lower.join("etc/os-release").exists(),
        "the lower keeps the file the overlay hid",
    );
}

#[test]
fn stacked_lowers_are_searched_base_first() {
    let Some(base) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-stacked");
    if !common::require::overlay(&dir) {
        return;
    }

    // A second lower carrying one file the base does not have, and one that
    // shadows a base path. The patches layer is added over the base, so it wins
    // the collision.
    let patches = dir.join("patches");
    std::fs::create_dir_all(patches.join("etc")).unwrap();
    std::fs::write(patches.join("etc/added"), b"from-patches\n").unwrap();
    std::fs::write(patches.join("etc/hostname"), b"from-patches\n").unwrap();
    let base_hostname = std::fs::read_to_string(base.join("etc/hostname")).unwrap_or_default();

    let upper = dir.join("upper");
    let status = Cage::builder()
        .overlay(
            ferroday_cage::Overlay::new()
                .lower(base)
                .lower(&patches)
                .upper(&upper),
        )
        .command("/bin/sh")
        .args([
            "-c",
            "cat /etc/added > /out-added && cat /etc/hostname > /out-hostname",
        ])
        .build()
        .expect("a valid stacked overlay configuration")
        .run()
        .expect("the stacked overlay cage launches");
    assert!(status.success(), "both layers are readable in the merge");

    // The later lower contributes what the base lacks.
    assert_eq!(
        std::fs::read_to_string(upper.join("out-added"))
            .unwrap()
            .trim(),
        "from-patches",
        "a file only the second lower has is visible",
    );
    // A later lower shadows an earlier one where both hold the same path.
    assert_eq!(
        std::fs::read_to_string(upper.join("out-hostname"))
            .unwrap()
            .trim(),
        "from-patches",
        "the layer added last wins a collision with the base",
    );
    assert_ne!(
        base_hostname.trim(),
        "from-patches",
        "the fixture's own file is what the patches layer shadowed",
    );
}

#[test]
fn an_overlay_without_an_upper_is_a_config_error() {
    let dir = common::scratch_dir("overlay-no-upper");
    let err = Cage::builder()
        .overlay(ferroday_cage::Overlay::new().lower(&dir))
        .command("/bin/sh")
        .build()
        .expect_err("an overlay with no upper has nowhere to write");
    assert!(
        matches!(
            err,
            ferroday_cage::Error::Config(ferroday_cage::ConfigError::OverlayUpperMissing {
                target: None,
                ..
            })
        ),
        "{err}"
    );
}

/// A stacked lower that does not exist names itself as the overlay lower, not
/// as the rootfs: the first lower is the rootfs, the rest are layers.
#[test]
fn a_missing_stacked_lower_names_its_role() {
    let dir = common::scratch_dir("overlay-missing-lower");
    let err = Cage::builder()
        .overlay(
            ferroday_cage::Overlay::new()
                .lower(&dir)
                .lower(dir.join("absent"))
                .upper(dir.join("upper")),
        )
        .command("/bin/sh")
        .build()
        .expect_err("a stacked lower that does not exist cannot be merged");
    assert!(
        matches!(
            err,
            ferroday_cage::Error::Config(ferroday_cage::ConfigError::OverlayDirUnusable {
                layer: ferroday_cage::OverlayLayer::Lower,
                ..
            })
        ),
        "{err}"
    );
    let message = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(
        message.contains("overlay lower directory"),
        "the message should name the layer: {message}"
    );
}

#[test]
fn a_work_directory_on_another_filesystem_is_refused_by_name() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-work-xdev");
    // `/dev/shm` is a tmpfs on every ordinary Linux host, and the scratch
    // directory lives under `target`, so the two are on different filesystems.
    // Without one, the premise of the test does not hold and there is nothing
    // to assert.
    let elsewhere = Path::new("/dev/shm");
    let (Ok(here), Ok(there)) = (
        std::fs::metadata(&dir).map(|meta| std::os::unix::fs::MetadataExt::dev(&meta)),
        std::fs::metadata(elsewhere).map(|meta| std::os::unix::fs::MetadataExt::dev(&meta)),
    ) else {
        common::require::FILESYSTEM.skip("no second filesystem to place the work directory on");
        return;
    };
    if here == there {
        common::require::premise_unmet("the scratch directory and /dev/shm share a filesystem");
        return;
    }

    // The overlay moves files between the upper and the work directory, so the
    // kernel requires them on one filesystem. The build says so, naming the
    // work directory, rather than letting the mount fail with a bare EXDEV.
    let work = elsewhere.join(format!("fcage-work-{}", std::process::id()));
    let err = Cage::builder()
        .overlay(
            ferroday_cage::Overlay::new()
                .lower(lower)
                .upper(dir.join("upper"))
                .work(&work),
        )
        .command("/bin/sh")
        .build()
        .expect_err("a work directory on another filesystem must be refused");
    let left_behind = work.exists();
    let _ = std::fs::remove_dir(&work);
    let message = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(
        message.contains("overlay work directory"),
        "the refusal must name the work directory: {message}"
    );
    assert!(
        !left_behind,
        "a refused build removes the layer directories it created"
    );
}

#[test]
fn a_bind_target_the_upper_had_deleted_stays_deleted_after_the_run() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-bind-over-deleted");
    if !common::require::overlay(&dir) {
        return;
    }
    for path in ["etc/os-release", "etc/apk/repositories"] {
        assert!(
            lower.join(path).is_file(),
            "the fixture carries {path}, which the test deletes",
        );
    }
    let upper = dir.join("upper");
    let source = dir.join("bound");
    std::fs::write(&source, b"bound\n").unwrap();

    // An earlier run deletes one file, which the upper records as a whiteout,
    // and replaces a directory, which it records as an opaque directory.
    let status = run(
        lower,
        &upper,
        "rm /etc/os-release && rm -r /etc/apk && mkdir /etc/apk",
    );
    assert!(status.success(), "the deletions go through the overlay");

    // A later run binds a file onto each deleted path. The merged view holds
    // nothing at either, so the launch creates both targets in the upper, and
    // the bind shows through them.
    let status = Cage::builder()
        .overlay_rootfs(lower, &upper)
        .bind_ro(&source, "/etc/os-release")
        .bind_ro(&source, "/etc/apk/repositories")
        .command("/bin/sh")
        .args([
            "-c",
            "test \"$(cat /etc/os-release)\" = bound && \
             test \"$(cat /etc/apk/repositories)\" = bound",
        ])
        .build()
        .expect("a valid overlay sandbox configuration")
        .run()
        .expect("the overlay sandbox launches");
    assert!(status.success(), "both binds are in place for the run");

    // Once the sandbox is gone the upper holds what it held before: the
    // deletions stand, rather than an empty file at each path or the lower's
    // files showing through again.
    assert!(
        run(
            lower,
            &upper,
            "test ! -e /etc/os-release && test ! -e /etc/apk/repositories"
        )
        .success(),
        "the run's targets were removed and the deletions restored",
    );
    let whiteout = std::fs::symlink_metadata(upper.join("etc/os-release"))
        .expect("the upper still records the deletion");
    assert!(
        std::os::unix::fs::FileTypeExt::is_char_device(&whiteout.file_type())
            && std::os::unix::fs::MetadataExt::rdev(&whiteout) == 0,
        "the deletion is recorded as a whiteout: {whiteout:?}",
    );
}

/// Every layer the build froze is opened at every launch without following a
/// link, so a link put in place since cannot redirect the next launch.
///
/// Between the build and the launch, the directory holding the upper and its
/// work directory is moved aside and a link to another holding the same names
/// takes its place. Followed, the sandbox would write there. The launch is
/// refused at the overlay instead.
#[test]
fn a_layer_replaced_with_a_link_since_the_build_is_refused_at_launch() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-frozen-layers");
    if !common::require::overlay(&dir) {
        return;
    }
    let (layers, elsewhere) = (dir.join("layers"), dir.join("elsewhere"));
    std::fs::create_dir_all(&layers).unwrap();
    let cage = Cage::builder()
        .overlay_rootfs(lower, layers.join("upper"))
        .command("/bin/sh")
        .args(["-c", "echo written > /written"])
        .build()
        .expect("a valid overlay cage configuration");

    for name in ["upper", ".upper.work"] {
        std::fs::create_dir_all(elsewhere.join(name)).unwrap();
    }
    std::fs::rename(&layers, dir.join("layers.moved")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &layers).unwrap();

    let err = cage.run().expect_err("the launch is refused");
    assert!(
        matches!(
            &err,
            Error::Setup { step: SetupStep::MountOverlayRoot, source, .. }
                if source.raw_os_error() == Some(Errno::LOOP.raw_os_error())
        ),
        "{err:?}"
    );
    assert!(!elsewhere.join("upper/written").exists());
}

/// A layer is handed to the kernel as a descriptor, so a path holding what the
/// overlay's option syntax separates layers and options with is mounted as the
/// directory it names.
#[test]
fn a_layer_path_holding_an_option_separator_mounts_the_directory_named() {
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-separators");
    if !common::require::overlay(&dir) {
        return;
    }
    let upper = dir.join(r"up\per:a,b");
    let status = run(lower, &upper, "echo written > /written");
    assert!(status.success(), "{status:?}");
    assert_eq!(
        std::fs::read_to_string(upper.join("written")).unwrap(),
        "written\n"
    );
}

/// A tree for an overlay mounted at a path: a file to keep, one to edit, and
/// one to delete, each holding `original`.
fn overlay_tree(dir: &Path) -> std::path::PathBuf {
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    for name in ["keep", "edit", "gone"] {
        std::fs::write(tree.join(name), b"original\n").unwrap();
    }
    tree
}

/// Asserts that the run of the script [`OVERLAID_WRITES`] left `tree` as it
/// was and recorded its writes in `upper`.
fn assert_writes_landed_in_the_upper(tree: &Path, upper: &Path) {
    for name in ["keep", "edit", "gone"] {
        assert_eq!(
            std::fs::read_to_string(tree.join(name)).unwrap(),
            "original\n",
            "the tree's {name} is untouched"
        );
    }
    assert!(!tree.join("added").exists(), "nothing is added to the tree");
    assert_eq!(
        std::fs::read_to_string(upper.join("added")).unwrap(),
        "new\n"
    );
    assert_eq!(
        std::fs::read_to_string(upper.join("edit")).unwrap(),
        "changed\n"
    );
    assert!(common::overlay::is_whiteout(&upper.join("gone")));
    assert!(
        !upper.join("keep").exists(),
        "a file only read is not copied up"
    );
}

/// What a run writes through an overlay of [`overlay_tree`] mounted at the
/// working directory.
const OVERLAID_WRITES: &str = "test \"$(cat keep)\" = original && echo new > added \
     && echo changed > edit && rm gone && test ! -e gone";

#[test]
fn an_overlay_at_a_path_takes_the_writes_to_its_tree() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-at-path");
    if !common::require::overlay(&dir) {
        return;
    }
    let tree = overlay_tree(&dir);
    let upper = dir.join("upper");
    let status = Cage::builder()
        .rootfs(rootfs)
        .overlay_at("/work", Overlay::new().lower(&tree).upper(&upper))
        .current_dir("/work")
        .command("/bin/sh")
        .args(["-c", OVERLAID_WRITES])
        .build()
        .expect("a valid overlay mount")
        .run()
        .expect("the sandbox launches");
    assert!(status.success(), "the overlaid tree reads and writes");
    assert_writes_landed_in_the_upper(&tree, &upper);
    assert!(
        !rootfs.join("work").join("added").exists(),
        "nothing lands in the root's mount point"
    );
}

/// The host's own root takes no overlay root, and an overlay at the working
/// tree's own path is how its writes are kept apart from it.
#[test]
fn an_overlay_at_a_path_in_the_hosts_root() {
    let dir = common::scratch_dir("overlay-at-path-host");
    if !common::require::overlay(&dir) {
        return;
    }
    let tree = std::fs::canonicalize(overlay_tree(&dir)).unwrap();
    let upper = dir.join("upper");
    let status = Cage::builder()
        .host_rootfs()
        .overlay_at(&tree, Overlay::new().lower(&tree).upper(&upper))
        .current_dir(&tree)
        .command("/bin/sh")
        .args(["-c", OVERLAID_WRITES])
        .build()
        .expect("a valid overlay mount")
        .run()
        .expect("the sandbox launches");
    assert!(status.success(), "the overlaid tree reads and writes");
    assert_writes_landed_in_the_upper(&tree, &upper);
}

/// A bind declared after the overlay lands inside it, read-only where it is
/// asked to be, and the empty file made as its target in the upper goes once
/// the sandbox is gone; the directory made above it stays, as a mount point
/// directory does.
#[test]
fn a_bind_inside_an_overlay_mount_holds_and_its_target_goes() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-at-path-bind");
    if !common::require::overlay(&dir) {
        return;
    }
    let tree = overlay_tree(&dir);
    let upper = dir.join("upper");
    let source = dir.join("source");
    std::fs::write(&source, b"bound\n").unwrap();
    let status = Cage::builder()
        .rootfs(rootfs)
        .overlay_at("/work", Overlay::new().lower(&tree).upper(&upper))
        .bind_ro(&source, "/work/sub/file")
        .command("/bin/sh")
        .args([
            "-c",
            "test \"$(cat /work/sub/file)\" = bound && ! (echo x > /work/sub/file) 2>/dev/null",
        ])
        .build()
        .expect("a valid overlay mount")
        .run()
        .expect("the sandbox launches");
    assert!(status.success(), "the bind reads and refuses a write");
    assert!(
        upper.join("sub").is_dir(),
        "the mount point directory stays"
    );
    assert!(
        !upper.join("sub/file").exists(),
        "the file made as the bind's target goes with the sandbox"
    );
    assert!(!tree.join("sub").exists(), "nothing lands in the tree");
    assert_eq!(std::fs::read(&source).unwrap(), b"bound\n");
}

/// A further command run in a started sandbox sees the overlay as the first
/// command does, and writes into the same upper.
#[test]
fn a_further_command_writes_into_the_same_upper() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-at-path-exec");
    if !common::require::overlay(&dir) {
        return;
    }
    let tree = overlay_tree(&dir);
    let upper = dir.join("upper");
    let cage = Cage::builder()
        .rootfs(rootfs)
        .overlay_at("/work", Overlay::new().lower(&tree).upper(&upper))
        .build()
        .expect("a valid overlay mount");
    let mut sandbox = cage.start().expect("the sandbox starts");
    for script in ["echo one > /work/from-exec", "echo two >> /work/from-exec"] {
        let status = sandbox
            .exec(&Exec::new("/bin/sh").args(["-c", script]))
            .expect("the further command launches")
            .wait()
            .expect("the further command is collected");
        assert!(status.success(), "{script}");
    }
    sandbox.terminate().expect("the sandbox is told to end");
    sandbox.wait().expect("the sandbox ends");
    assert_eq!(
        std::fs::read_to_string(upper.join("from-exec")).unwrap(),
        "one\ntwo\n"
    );
    assert!(!tree.join("from-exec").exists());
}

/// Set inside the handoff test's sandbox to make the probe test launch its
/// overlay rather than return: the name of the upper to write through.
#[cfg(feature = "hardening")]
const HANDOFF_PROBE: &str = "FERRODAY_CAGE_TEST_OVERLAY_HANDOFF_PROBE";

/// Where the test binary is bound inside the handoff test's sandbox.
#[cfg(feature = "hardening")]
const PROBE_PATH: &str = "/probe";

/// Where the fixture root is bound inside it, as the overlay's lower.
#[cfg(feature = "hardening")]
const LOWER: &str = "/lower";

/// Where the scratch directory is bound inside it, writable, to hold the
/// overlay's upper on the filesystem the test found able to carry one.
#[cfg(feature = "hardening")]
const SCRATCH: &str = "/scratch";

/// `FSCONFIG_SET_FD`, the `fsconfig` command that hands the kernel a
/// descriptor: an overlay's layer, here.
#[cfg(feature = "hardening")]
const FSCONFIG_SET_FD: u64 = 5;

#[cfg(feature = "hardening")]
#[test]
fn an_overlay_mounts_by_path_where_the_kernel_takes_no_layer_as_a_descriptor() {
    // A kernel that takes no layer as a descriptor answers the first one with
    // EOPNOTSUPP before Linux 6.5 and with EINVAL after, or, as Ubuntu 24.04's
    // 6.8 kernel does, with EBADF. A filter that answers the handoff so stands
    // in for such a kernel on any host: the overlay launched under it names each
    // layer by its /proc/self/fd path instead. Any other answer is the mount's
    // own failure, which the launch reports rather than retries.
    let Some(lower) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("overlay-handoff");
    if !common::require::overlay(&dir) || !common::require::seccomp() {
        return;
    }
    let exe = std::env::current_exe().expect("the test binary has a path");
    let fsconfig = ferroday_cage::SeccompRules::syscall("fsconfig").expect("the host has fsconfig");
    for (errno, mounts) in [
        (libc::EOPNOTSUPP, true),
        (libc::EINVAL, true),
        (libc::EBADF, true),
        (libc::EPERM, false),
    ] {
        let rules = ferroday_cage::SeccompRules::denying([])
            .rule(
                fsconfig,
                [ferroday_cage::SeccompArg::eq_dword(1, FSCONFIG_SET_FD)],
            )
            .listed_action(ferroday_cage::SeccompAction::Errno(
                u16::try_from(errno).expect("an errno fits"),
            ));
        let output = common::host_userland()
            .bind_ro(&exe, PROBE_PATH)
            .bind_ro(lower, LOWER)
            .bind(&dir, SCRATCH)
            .mount_filter(false)
            .seccomp(ferroday_cage::SeccompPolicy::Rules(rules))
            .command(PROBE_PATH)
            .args(common::rerun_args(&common::test_name!(
                probe_an_overlay_launch
            )))
            .env(HANDOFF_PROBE, format!("upper-{errno}"))
            .build()
            .expect("a valid sandbox configuration")
            .output()
            .expect("the sandbox launches");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("probe done"),
            "errno {errno}: the probe did not finish:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(
            stdout.contains("probe mounted"),
            mounts,
            "errno {errno}:\n{stdout}"
        );
    }
}

/// The handoff test's inner run: an overlay-rooted launch over [`LOWER`],
/// saying whether the write it made landed in the upper.
#[cfg(feature = "hardening")]
#[test]
fn probe_an_overlay_launch() {
    let Some(name) = std::env::var_os(HANDOFF_PROBE) else {
        return;
    };
    let upper = Path::new(SCRATCH).join(name);
    let launched = Cage::builder()
        .overlay_rootfs(LOWER, &upper)
        .command("/bin/sh")
        .args(["-c", "echo landed > /marker"])
        .build()
        .map_err(|err| ferroday_cage::ErrorChain::new(&err).to_string())
        .and_then(|cage| {
            cage.run()
                .map_err(|err| ferroday_cage::ErrorChain::new(&err).to_string())
        });
    match launched {
        Ok(status)
            if status.success()
                && std::fs::read_to_string(upper.join("marker"))
                    .is_ok_and(|text| text == "landed\n") =>
        {
            println!("probe mounted");
        }
        Ok(status) => println!("probe ran: {status:?}"),
        Err(err) => println!("probe refused: {err}"),
    }
    println!("probe done");
}
