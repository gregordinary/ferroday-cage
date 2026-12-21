//! Integration tests for the host's own root: the host's tree, read-only, with
//! the paths it hides by default, and the two mount kinds that take something
//! away on any root, a hidden path and a path made read-only.
//!
//! The command is the host's own `/bin/sh`, so no fixture root is needed.

mod common;

use common::Collect;

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use ferroday_cage::{
    Cage, CageBuilder, ConfigError, Error, Overlay, ResolvedMount, ResolvedRoot, SetupStep,
};

/// Runs `script` under `builder`'s sandbox with `/bin/sh`, its errors folded
/// into its output, and returns whether it exited cleanly and what it printed.
fn run(builder: CageBuilder, script: &str) -> (bool, String) {
    let mut observer = Collect::default();
    let status = builder
        .command("/bin/sh")
        .args(["-c", &format!("exec 2>&1; {script}")])
        .build()
        .expect("a valid sandbox configuration")
        .run_with(&mut observer)
        .expect("the sandbox runs");
    (
        status.success(),
        String::from_utf8_lossy(&observer.stdout).into_owned(),
    )
}

#[test]
fn the_host_s_files_are_read_and_written_nowhere_but_the_sandbox_s_own() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-writes");
    let place = work.to_str().expect("a UTF-8 scratch path");
    let (ok, printed) = run(
        Cage::builder().host_rootfs().bind(&work, &work),
        &format!(
            "test -r /etc/passwd && echo read; \
             touch /etc/written || echo etc refused; \
             touch /usr/written || echo usr refused; \
             touch /tmp/written && echo tmp written; \
             touch {place}/written && echo bind written"
        ),
    );
    assert!(ok, "{printed}");
    for line in [
        "read",
        "etc refused",
        "usr refused",
        "tmp written",
        "bind written",
    ] {
        assert!(printed.contains(line), "{line:?} missing from {printed}");
    }
    assert!(
        printed.contains("Read-only file system"),
        "a write to the host's tree is EROFS: {printed}"
    );
    assert!(work.join("written").is_file(), "the bind is writable");
    assert!(!Path::new("/etc/written").exists());
}

#[test]
fn the_default_hides_leave_the_host_s_homes_and_sockets_out() {
    if !common::require::userns() {
        return;
    }
    let (ok, printed) = run(
        Cage::builder().host_rootfs(),
        "for path in /home /root /run /var/tmp; do \
             echo \"$path: $(ls -A $path | wc -l)\"; \
         done; \
         touch /run/written || echo run refused",
    );
    assert!(ok, "{printed}");
    for path in ["/home", "/root", "/run", "/var/tmp"] {
        assert!(
            printed.contains(&format!("{path}: 0")),
            "{path} is not empty: {printed}"
        );
    }
    assert!(printed.contains("run refused"), "{printed}");

    // The session bus, where the host has one, is among what /run held.
    if let Some(bus) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(|dir| Path::new(&dir).join("bus"))
        .filter(|bus| bus.exists())
    {
        let bus = bus.to_str().expect("a UTF-8 bus path").to_owned();
        let (ok, printed) = run(
            Cage::builder().host_rootfs(),
            &format!("test -e {bus} && echo bus visible || echo bus hidden"),
        );
        assert!(ok, "{printed}");
        assert!(printed.contains("bus hidden"), "{printed}");
    }
}

#[test]
fn a_default_hide_is_listed_and_one_taken_back_shows_the_host_s_own() {
    if !common::require::userns() {
        return;
    }
    let hides = |builder: CageBuilder| -> Vec<String> {
        builder
            .command("/bin/true")
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
            .mounts
            .into_iter()
            .filter_map(|mount| match mount {
                ResolvedMount::Hide { target, .. } => Some(target.display().to_string()),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        hides(Cage::builder().host_rootfs()),
        ["/home", "/root", "/run", "/var/run", "/var/tmp"]
    );
    assert_eq!(
        hides(Cage::builder().host_rootfs().reveal("/var/tmp")),
        ["/home", "/root", "/run", "/var/run"]
    );
    // Where the managed profile mounts no `/proc`, `/dev` or `/tmp` of the
    // sandbox's own, the host's is hidden in its place, and can be taken back.
    assert_eq!(
        hides(
            Cage::builder()
                .host_rootfs()
                .mount_dev(false)
                .mount_tmp(false)
                .reveal("/run")
        ),
        ["/home", "/root", "/var/run", "/var/tmp", "/dev", "/tmp"]
    );
    assert_eq!(
        hides(
            Cage::builder()
                .host_rootfs()
                .mount_tmp(false)
                .reveal("/tmp")
        ),
        ["/home", "/root", "/run", "/var/run", "/var/tmp"]
    );
    // Opting out of the managed profile takes them with it; the procfs the
    // command's nested namespace needs is then the profile's own.
    assert!(
        hides(
            Cage::builder()
                .host_rootfs()
                .managed_mounts(false)
                .raw_mount(ferroday_cage::RawMount::new("/proc").fstype("proc"))
        )
        .is_empty()
    );
    assert_eq!(
        Cage::builder()
            .host_rootfs()
            .command("/bin/true")
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
            .root,
        ResolvedRoot::HostReadOnly
    );

    let (ok, printed) = run(
        Cage::builder().host_rootfs().mount_tmp(false),
        "ls -A /tmp | wc -l; touch /tmp/written || echo refused",
    );
    assert!(ok, "{printed}");
    assert!(
        printed.starts_with("0\n") && printed.contains("refused"),
        "{printed}"
    );

    let (ok, printed) = run(
        Cage::builder().host_rootfs().reveal("/var/tmp"),
        "ls -A /var/tmp | wc -l",
    );
    assert!(ok, "{printed}");
    let host = std::fs::read_dir("/var/tmp").map_or(0, |entries| entries.count());
    assert_eq!(printed.trim(), host.to_string());
}

#[test]
fn a_host_device_opens_only_where_a_bind_names_it() {
    if !common::require::userns() {
        return;
    }
    let write = "echo x > /dev/null && echo null written";
    // The managed `/dev` binds its devices, and they open.
    let (ok, printed) = run(Cage::builder().host_rootfs(), write);
    assert!(ok, "{printed}");
    assert!(printed.contains("null written"), "{printed}");
    // Without it the host's `/dev` is in view, and its devices do not open.
    let unmanaged = || {
        Cage::builder()
            .host_rootfs()
            .managed_mounts(false)
            .raw_mount(ferroday_cage::RawMount::new("/proc").fstype("proc"))
    };
    let (_, printed) = run(
        unmanaged(),
        &format!("test -c /dev/null && echo a device; {write}"),
    );
    assert!(printed.contains("a device"), "{printed}");
    assert!(!printed.contains("null written"), "{printed}");
    assert!(printed.contains("Permission denied"), "{printed}");
    // A bind names a device, as one file or as a tree of them.
    for builder in [
        unmanaged().bind("/dev/null", "/dev/null"),
        unmanaged().bind_ro("/dev", "/dev"),
    ] {
        let (ok, printed) = run(builder, write);
        assert!(ok, "{printed}");
        assert!(printed.contains("null written"), "{printed}");
    }
}

#[test]
fn a_path_not_hidden_by_default_is_not_taken_back() {
    for builder in [
        Cage::builder().host_rootfs().reveal("/etc"),
        Cage::builder().empty_rootfs().reveal("/run"),
        // The managed `/tmp` covers the host's, so nothing hides it.
        Cage::builder().host_rootfs().reveal("/tmp"),
    ] {
        match builder.command("/bin/true").build() {
            Err(Error::Config(ConfigError::RevealUnhidden { .. })) => {}
            other => panic!("a reveal of nothing hidden: {other:?}"),
        }
    }
}

#[test]
fn a_missing_mount_target_is_refused_at_build_and_nothing_is_created() {
    // A target outside every filesystem the sandbox mounts: a scratch
    // directory would not do, since it sits under `/tmp` or `/home`.
    let work = common::scratch_dir("host-root-missing");
    let target = Path::new("/etc/ferroday-cage-test/missing").to_path_buf();
    match Cage::builder()
        .host_rootfs()
        .bind(&work, &target)
        .command("/bin/true")
        .build()
    {
        Err(Error::Config(ConfigError::MountTargetMissing { target: at, .. })) => {
            assert_eq!(at, target);
        }
        other => panic!("a missing bind target on the host's root: {other:?}"),
    }
    assert!(!target.exists());
    // Beneath a filesystem the sandbox mounts, the same target is created
    // there, and nothing reaches the host.
    if !common::require::userns() {
        return;
    }
    let (ok, printed) = run(
        Cage::builder()
            .host_rootfs()
            .bind(&work, "/tmp/made/for/the/bind"),
        "test -d /tmp/made/for/the/bind && echo made",
    );
    assert!(ok && printed.contains("made"), "{printed}");
}

#[test]
fn a_hidden_directory_is_empty_and_read_only_and_a_mount_still_lands_beneath_it() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-hide-dir");
    let secrets = work.join("secrets");
    std::fs::create_dir_all(secrets.join("deep")).unwrap();
    std::fs::write(secrets.join("token"), b"secret\n").unwrap();
    let kept = common::scratch_dir("host-root-hide-dir-kept");
    std::fs::write(kept.join("note"), b"kept\n").unwrap();
    let place = secrets.to_str().expect("a UTF-8 scratch path");
    let (ok, printed) = run(
        Cage::builder()
            .host_rootfs()
            .bind(&work, &work)
            .hide(&secrets)
            .bind(&kept, secrets.join("kept")),
        &format!("ls -A {place}; touch {place}/written || echo refused; cat {place}/kept/note"),
    );
    assert!(ok, "{printed}");
    assert!(
        !printed.contains("token") && !printed.contains("deep"),
        "{printed}"
    );
    assert!(printed.contains("refused"), "{printed}");
    assert!(printed.contains("kept"), "{printed}");
    assert!(
        secrets.join("token").is_file(),
        "the host's file is untouched"
    );
}

#[test]
fn a_hidden_file_reads_empty_and_refuses_a_write_with_erofs() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-hide-file");
    let env = work.join(".env");
    std::fs::write(&env, b"API_KEY=secret\n").unwrap();
    let place = env.to_str().expect("a UTF-8 scratch path");
    for builder in [
        Cage::builder().host_rootfs().bind(&work, &work),
        common::host_userland().bind(&work, &work),
    ] {
        let (ok, printed) = run(
            builder.hide(&env),
            &format!(
                "test -f {place} && echo regular; \
                 echo \"size $(wc -c < {place})\"; \
                 echo overwritten > {place} || echo refused"
            ),
        );
        assert!(ok, "{printed}");
        assert!(printed.contains("regular"), "{printed}");
        assert!(printed.contains("size 0"), "{printed}");
        assert!(printed.contains("Read-only file system"), "{printed}");
        assert_eq!(std::fs::read(&env).unwrap(), b"API_KEY=secret\n");
    }
}

#[test]
fn a_missing_hidden_path_hides_nothing() {
    if !common::require::userns() {
        return;
    }
    let (ok, printed) = run(
        Cage::builder().host_rootfs().hide("/no/such/path/anywhere"),
        "echo ran",
    );
    assert!(ok && printed.contains("ran"), "{printed}");
}

#[test]
fn a_read_only_path_refuses_writes_inside_a_writable_bind() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-read-only");
    std::fs::create_dir_all(work.join(".git/hooks")).unwrap();
    let place = work.to_str().expect("a UTF-8 scratch path");
    for builder in [Cage::builder().host_rootfs(), common::host_userland()] {
        let (ok, printed) = run(
            builder
                .bind(&work, &work)
                .read_only(work.join(".git/hooks")),
            &format!(
                "touch {place}/.git/hooks/pre-commit || echo hooks refused; \
                 touch {place}/written && echo tree written"
            ),
        );
        assert!(ok, "{printed}");
        assert!(printed.contains("hooks refused"), "{printed}");
        assert!(printed.contains("tree written"), "{printed}");
        assert!(!work.join(".git/hooks/pre-commit").exists());
    }

    // A path made read-only that is not there fails the launch, rather than
    // leaving a path the command could create.
    let result = Cage::builder()
        .host_rootfs()
        .bind(&work, &work)
        .read_only(work.join("absent"))
        .command("/bin/true")
        .build()
        .expect("a valid sandbox configuration")
        .run();
    assert!(
        matches!(
            result,
            Err(Error::Setup {
                step: ferroday_cage::SetupStep::OpenMountTarget,
                ..
            })
        ),
        "{result:?}"
    );
}

/// A project and a directory beside it, each holding a secret, with a link to
/// each in the project that leads out of it: `.env`, absolute and back into the
/// project, `up`, whose `..` climbs out, and `cfg` and `out`, the same for a
/// directory above a path. Returns the two.
fn linked_project(tag: &str) -> (PathBuf, PathBuf) {
    let scratch = std::fs::canonicalize(common::scratch_dir(tag)).expect("the scratch resolves");
    let (project, beside) = (scratch.join("project"), scratch.join("beside"));
    std::fs::create_dir_all(project.join("config")).unwrap();
    std::fs::create_dir(&beside).unwrap();
    std::fs::write(project.join("config/env"), b"TOKEN=in").unwrap();
    std::fs::write(beside.join("env"), b"TOKEN=out").unwrap();
    symlink(project.join("config/env"), project.join(".env")).unwrap();
    symlink("../beside/env", project.join("up")).unwrap();
    symlink(project.join("config"), project.join("cfg")).unwrap();
    symlink("../beside", project.join("out")).unwrap();
    (project, beside)
}

/// The links of [`linked_project`], each at the end of a path and in a
/// directory above it.
const LINKED: [[&str; 2]; 2] = [[".env", "up"], ["cfg/env", "out/env"]];

/// A command asked for a path through a link reaches what the link leads to
/// from the sandbox's root, so a hide of the path hides that, where the link is
/// in a bind and leaves it.
#[test]
fn a_path_hidden_through_a_link_out_of_a_bind_is_hidden_where_the_link_leads() {
    if !common::require::userns() {
        return;
    }
    let (project, beside) = linked_project("hide-through-link");
    let at = |path: &str| project.join(path).display().to_string();
    for paths in LINKED {
        let (ok, printed) = run(
            paths.iter().fold(
                Cage::builder()
                    .host_rootfs()
                    .bind(&project, &project)
                    .bind(&beside, &beside),
                |builder, path| builder.hide(project.join(path)),
            ),
            &format!(
                "cat {env} {up} {inside} {outside}; echo read; \
                 echo planted >> {env} || echo env refused; \
                 echo planted >> {up} || echo up refused",
                env = at(".env"),
                up = at("up"),
                inside = at("config/env"),
                outside = beside.join("env").display(),
            ),
        );
        assert!(ok, "{paths:?}: {printed}");
        assert!(!printed.contains("TOKEN"), "{paths:?}: {printed}");
        for line in ["read", "env refused", "up refused"] {
            assert!(printed.contains(line), "{paths:?}: {line:?} in {printed}");
        }
        let kept = |path: PathBuf| std::fs::read(path).unwrap();
        assert_eq!(kept(project.join("config/env")), b"TOKEN=in", "{paths:?}");
        assert_eq!(kept(beside.join("env")), b"TOKEN=out", "{paths:?}");
    }
}

/// A path made read-only through such a link is read-only where the command
/// reaches it, and its name is held there.
#[test]
fn a_path_read_only_through_a_link_out_of_a_bind_is_held_where_the_link_leads() {
    if !common::require::userns() {
        return;
    }
    let (project, beside) = linked_project("read-only-through-link");
    let project_at = project.display();
    for paths in LINKED {
        let (ok, printed) = run(
            paths.iter().fold(
                Cage::builder()
                    .host_rootfs()
                    .bind(&project, &project)
                    .bind(&beside, &beside),
                |builder, path| builder.read_only(project.join(path)),
            ),
            &format!(
                "cd {project_at}; cat .env up; \
                 echo planted >> .env || echo env refused; \
                 echo planted >> up || echo up refused; \
                 mv config moved || echo config held; \
                 rm {} || echo name held; \
                 echo fine > config/other && echo wrote beside it",
                beside.join("env").display(),
            ),
        );
        assert!(ok, "{paths:?}: {printed}");
        for line in [
            "TOKEN=inTOKEN=out",
            "env refused",
            "up refused",
            "config held",
            "name held",
            "wrote beside it",
        ] {
            assert!(printed.contains(line), "{paths:?}: {line:?} in {printed}");
        }
    }
}

/// A mount placed through such a link lands where the command finds it, the
/// target made there where nothing holds it.
#[test]
fn a_mount_through_a_link_out_of_a_bind_lands_where_the_link_leads() {
    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("mount-through-link");
    let (project, beside) = (scratch.join("project"), scratch.join("beside"));
    std::fs::create_dir_all(project.join("config")).unwrap();
    std::fs::create_dir(&beside).unwrap();
    symlink("/work/config", project.join("cfg")).unwrap();
    symlink("../beside", project.join("out")).unwrap();
    let source = scratch.join("source");
    std::fs::write(&source, b"bound").unwrap();
    let (ok, printed) = run(
        common::host_userland()
            .bind(&project, "/work")
            .bind(&beside, "/beside")
            .bind_ro(&source, "/work/cfg/file")
            .bind_ro(&source, "/work/out/new/file"),
        "cat /work/config/file /beside/new/file",
    );
    assert!(ok, "{printed}");
    assert_eq!(printed, "boundbound");
}

/// Under the host's own root, what a mount target needs is created where its
/// links lead, inside a filesystem of the sandbox's own, whether anything
/// stands at the link's end or not: targets named through links in a bound
/// tree into the managed `/tmp` land in the sandbox's `/tmp`.
#[test]
fn a_mount_through_a_link_into_a_filesystem_of_the_sandbox_s_own_lands_there() {
    if !common::require::userns() {
        return;
    }
    let scratch =
        std::fs::canonicalize(common::scratch_dir("host-root-led")).expect("the scratch resolves");
    let (project, kept, source) = (
        scratch.join("project"),
        scratch.join("kept"),
        scratch.join("source"),
    );
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(&kept).unwrap();
    std::fs::write(kept.join("note"), b"kept").unwrap();
    std::fs::write(&source, b"bound").unwrap();
    symlink("/tmp/led/file", project.join("file")).unwrap();
    symlink("/tmp/led/dir", project.join("dir")).unwrap();
    let (ok, printed) = run(
        Cage::builder()
            .host_rootfs()
            .bind(&project, &project)
            .bind_ro(&source, project.join("file"))
            .bind(&kept, project.join("dir")),
        "cat /tmp/led/file /tmp/led/dir/note",
    );
    assert!(ok, "{printed}");
    assert_eq!(printed, "boundkept");
}

/// A link that leads to the sandbox's own root names nothing a mount can be
/// made at, and the launch says which path it was.
#[test]
fn a_path_that_leads_to_the_root_itself_fails_the_launch_by_name() {
    if !common::require::userns() {
        return;
    }
    let tree = common::scratch_dir("hide-the-root");
    symlink("/", tree.join("top")).unwrap();
    let cage = Cage::builder()
        .empty_rootfs()
        .bind(&tree, "/work")
        .hide("/work/top")
        .command("/bin/sh")
        .build()
        .expect("a valid sandbox configuration");
    match cage.run().unwrap_err() {
        Error::Setup {
            step: SetupStep::OpenMountTarget,
            detail: Some(detail),
            ..
        } => assert!(detail.contains("/work/top"), "{detail}"),
        other => panic!("expected a detailed setup error, got {other:?}"),
    }
}

#[test]
fn a_read_only_path_keeps_its_name_while_the_directories_above_it_stay_writable() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-read-only-name");
    std::fs::create_dir_all(work.join("lib/sub")).unwrap();
    std::fs::write(
        work.join("lib/sub/.git"),
        b"gitdir: ../../.git/modules/sub\n",
    )
    .unwrap();
    let place = work.to_str().expect("a UTF-8 scratch path");
    for builder in [Cage::builder().host_rootfs(), common::host_userland()] {
        let (ok, printed) = run(
            builder
                .bind(&work, &work)
                .read_only(work.join("lib/sub/.git")),
            &format!(
                "cd {place}; \
                 mv lib/sub lib/sub.held || echo sub held; \
                 mv lib lib.held || echo lib held; \
                 rmdir lib/sub || echo sub kept; \
                 echo planted > lib/sub/.git || echo name refused; \
                 touch lib/sub/inside lib/beside && echo contents written"
            ),
        );
        assert!(ok, "{printed}");
        for said in [
            "sub held",
            "lib held",
            "sub kept",
            "name refused",
            "contents written",
        ] {
            assert!(printed.contains(said), "{said}: {printed}");
        }
        assert_eq!(
            std::fs::read(work.join("lib/sub/.git")).unwrap(),
            b"gitdir: ../../.git/modules/sub\n"
        );
        assert!(work.join("lib/sub/inside").is_file());
        assert!(!work.join("lib.held").exists() && !work.join("lib/sub.held").exists());
    }
}

/// How many mounts a sandbox over the host's userland holds with `work` bound
/// at `/work` and, with a `depth`, the file that many directories into it made
/// read-only, as the command's mount table counts them.
fn mounts_holding_a_name(work: &Path, depth: Option<usize>) -> usize {
    let mut builder = common::host_userland().bind(work, "/work");
    if let Some(depth) = depth {
        let path = format!("{}kept", "d/".repeat(depth));
        std::fs::create_dir_all(work.join("d/".repeat(depth))).unwrap();
        std::fs::write(work.join(&path), b"kept").unwrap();
        builder = builder.read_only(Path::new("/work").join(&path));
    }
    let (ok, printed) = run(builder, "grep -c . /proc/self/mountinfo");
    assert!(ok, "{printed}");
    printed.trim().parse().expect("a count of mounts")
}

#[test]
fn holding_a_name_adds_two_mounts_for_each_directory_held() {
    if !common::require::userns() {
        return;
    }
    let work = common::scratch_dir("host-root-read-only-depth");
    let bound = mounts_holding_a_name(&work, None);
    for depth in [1, 4, 10, 40] {
        // The path itself, and each directory above it with the copy of the
        // path beneath it.
        assert_eq!(
            mounts_holding_a_name(&work, Some(depth)) - bound,
            1 + 2 * depth,
            "{depth} directories between the bind and the path",
        );
    }
}

#[test]
fn a_name_in_a_mount_another_path_s_holds_cover_is_held_as_well() {
    if !common::require::userns() {
        return;
    }
    // Holding the directories above `a/b/c/t` covers the mount at `a/b/x` with
    // a copy, which is what the command sees. The directories above the path
    // made read-only in that mount are held through the copy too, in whichever
    // order the profile names the two.
    let work = common::scratch_dir("host-root-read-only-nested");
    let (tree, inner) = (work.join("tree"), work.join("inner"));
    std::fs::create_dir_all(tree.join("a/b/c")).unwrap();
    std::fs::create_dir_all(tree.join("a/b/x")).unwrap();
    std::fs::write(tree.join("a/b/c/t"), b"t").unwrap();
    std::fs::create_dir_all(inner.join("d/e")).unwrap();
    std::fs::write(inner.join("d/e/t"), b"t").unwrap();

    // What stands at `a/b/x`, with where in the sandbox it holds `inner`.
    type Shape<'a> = (&'a str, &'a dyn Fn(CageBuilder) -> CageBuilder);
    let bound = |builder: CageBuilder| builder.bind(&inner, "/work/a/b/x");
    let hidden = |builder: CageBuilder| {
        builder
            .hide("/work/a/b/x")
            .bind(&inner, "/work/a/b/x/inner")
    };
    let overlaid = |builder: CageBuilder| {
        let layers = Overlay::new().lower(&inner).upper(work.join("upper"));
        builder.overlay_at("/work/a/b/x", layers)
    };
    let mut shapes: Vec<Shape<'_>> = vec![("x", &bound), ("x/inner", &hidden)];
    if common::require::overlay(&work) {
        shapes.push(("x", &overlaid));
    }
    for (at, shape) in shapes {
        for inner_first in [false, true] {
            let mut paths = ["/work/a/b/c/t".to_string(), format!("/work/a/b/{at}/d/e/t")];
            if inner_first {
                paths.reverse();
            }
            let mut builder = shape(common::host_userland().bind(&tree, "/work"));
            for path in &paths {
                builder = builder.read_only(path);
            }
            let (ok, printed) = run(
                builder,
                &format!(
                    "cd /work/a/b/{at}; \
                     mv d/e d/moved || echo e held; \
                     mv d moved || echo d held; \
                     echo planted > d/e/t || echo t refused; \
                     touch d/written d/e/written && echo contents written; \
                     cd /work; \
                     mv a/b/c a/b/moved || echo c held; \
                     mv a/b/x a/b/moved || echo x held; \
                     mv a moved || echo a held"
                ),
            );
            assert!(ok, "{at}, inner first {inner_first}: {printed}");
            for said in [
                "e held",
                "d held",
                "t refused",
                "contents written",
                "c held",
                "x held",
                "a held",
            ] {
                assert!(
                    printed.contains(said),
                    "{said}, {at}, inner first {inner_first}: {printed}"
                );
            }
        }
    }
}

#[test]
fn a_path_is_hidden_in_what_covers_the_mount_it_is_beneath() {
    if !common::require::userns() {
        return;
    }
    // `l` is a link to `a`, so a step naming `/work/l/b` covers the mount at
    // `/work/a/b/x`, and one naming `/work/a/b` the mount at `/work/l/b/x`,
    // which neither path says. What is hidden at the covered mount's path is
    // hidden in what the command sees there.
    let work = common::scratch_dir("host-root-hidden-covered");
    let (tree, inner, other) = (work.join("tree"), work.join("inner"), work.join("other"));
    std::fs::create_dir_all(tree.join("a/b/x")).unwrap();
    std::os::unix::fs::symlink("a", tree.join("l")).unwrap();
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::create_dir_all(other.join("x")).unwrap();
    for dir in [&inner, &other.join("x")] {
        std::fs::write(dir.join("key"), b"secret").unwrap();
        std::fs::write(dir.join("shown"), b"shown").unwrap();
    }
    for (mounted, covering) in [
        ("/work/a/b/x", "/work/l/b"),
        ("/work/l/b/x", "/work/a/b"),
        // By the paths as well.
        ("/work/a/b/x", "/work/a/b"),
    ] {
        for bound in [false, true] {
            let builder = common::host_userland()
                .bind(&tree, "/work")
                .bind(&inner, mounted);
            let builder = match bound {
                true => builder.bind(&other, covering),
                false => builder.read_only(covering),
            };
            let (ok, printed) = run(
                builder.hide(format!("{mounted}/key")),
                "cat /work/a/b/x/shown /work/a/b/x/key /work/l/b/x/key",
            );
            assert!(ok, "{mounted}, {covering}, {bound}: {printed}");
            assert_eq!(printed, "shown", "{mounted}, {covering}, {bound}");
        }
    }
}

#[test]
fn a_file_bound_over_one_the_sandbox_cannot_read_binds() {
    if !common::require::userns() {
        return;
    }
    // The host's shadow file is its root's, and unreadable to the calling
    // user, so to the sandbox's root as well.
    let shadow = Path::new("/etc/shadow");
    if std::fs::File::open(shadow).is_ok() || !shadow.is_file() {
        common::require::premise_unmet(
            "the caller can read /etc/shadow, or the host has none, so no file here is \
             unreadable to the sandbox's root",
        );
        return;
    }
    let (ok, printed) = run(
        common::host_userland()
            .bind_ro("/etc", "/etc")
            .bind_ro("/etc/os-release", "/etc/shadow"),
        "grep -c . /etc/shadow",
    );
    assert!(ok, "{printed}");
    let lines = std::fs::read_to_string("/etc/os-release")
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .count();
    assert_eq!(printed.trim(), lines.to_string());
}

#[test]
fn holding_a_read_only_path_s_name_leaves_a_read_only_root_read_only() {
    if !common::require::userns() {
        return;
    }
    // The empty root is made read-only once the profile is in place. The
    // directories above `/held/path/work`, made in it for the bind, are held
    // after that, so they stay as read-only as the root they are in.
    let work = common::scratch_dir("host-root-read-only-held-root");
    let (ok, printed) = run(
        common::host_userland()
            .bind(&work, "/held/path/work")
            .read_only("/held/path/work"),
        "touch /held/written || echo root refused; \
         touch /held/path/written || echo path refused; \
         touch /held/path/work/written || echo work refused",
    );
    assert!(ok, "{printed}");
    for said in ["root refused", "path refused", "work refused"] {
        assert!(printed.contains(said), "{said}: {printed}");
    }
}

/// Set inside the sandbox to make [`probe_unix_connect`] connect rather than
/// return: the socket paths to connect to, joined as a `PATH` is.
#[cfg(feature = "hardening")]
const PROBE: &str = "FERRODAY_CAGE_TEST_UNIX_SOCKET_PROBE";

/// Where the test binary is bound inside the sandbox: inside the managed
/// `/tmp`, where the host's own root lets a target be made.
#[cfg(feature = "hardening")]
const PROBE_PATH: &str = "/tmp/probe";

/// Inside the sandbox: connects to each socket the outer test named, then to
/// one this process created itself, and prints what each connection met.
#[cfg(feature = "hardening")]
#[test]
fn probe_unix_connect() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let Some(paths) = std::env::var_os(PROBE) else {
        return;
    };
    println!();
    let outcome = |path: &Path| match UnixStream::connect(path) {
        Ok(_) => "ok".to_string(),
        Err(err) => format!("errno {}", err.raw_os_error().unwrap_or(0)),
    };
    for path in std::env::split_paths(&paths) {
        println!("connect {} {}", path.display(), outcome(&path));
    }
    let own = Path::new("/tmp/own.sock");
    let _listener = UnixListener::bind(own).expect("the probe's own socket binds");
    println!("connect own {}", outcome(own));
    println!("probe done");
}

/// Runs [`probe_unix_connect`] in `builder`'s sandbox, which binds `sockets`
/// at `/tmp/s`, and returns each connection's outcome, by the path inside the
/// sandbox, or `own` for the probe's own socket.
#[cfg(feature = "hardening")]
fn probe_connections(
    builder: CageBuilder,
    sockets: &Path,
) -> std::collections::BTreeMap<String, String> {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let output = builder
        .bind(sockets, "/tmp/s")
        .bind_ro(&exe, PROBE_PATH)
        .command(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_unix_connect)))
        .env(PROBE, "/tmp/s/granted/sock:/tmp/s/other/sock")
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox launches");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("probe done"),
        "the probe did not report:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("connect "))
        .map(|line| {
            let (path, outcome) = line.split_once(' ').expect("a path and an outcome");
            (path.to_string(), outcome.to_string())
        })
        .collect()
}

/// A scratch directory holding a listening socket in `granted/` and another in
/// `other/`, made through this process's descriptor for the directory so the
/// sockets' paths fit a socket address however deep the fixture cache sits.
#[cfg(feature = "hardening")]
fn listening_sockets(
    name: &str,
) -> (
    std::path::PathBuf,
    std::fs::File,
    [std::os::unix::net::UnixListener; 2],
) {
    use std::os::fd::AsRawFd as _;

    let dir = common::scratch_dir(name);
    let handle = std::fs::File::open(&dir).expect("the scratch directory opens");
    let listen = |sub: &str| {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
        let short = format!("/proc/self/fd/{}/{sub}/sock", handle.as_raw_fd());
        std::os::unix::net::UnixListener::bind(short).expect("the socket binds")
    };
    let listeners = [listen("granted"), listen("other")];
    (dir, handle, listeners)
}

#[cfg(feature = "hardening")]
#[test]
fn the_unix_socket_restriction_refuses_a_host_socket_and_admits_a_granted_one() {
    use ferroday_cage::FsAccess;

    if !common::require::userns() || !common::landlock_resolve_unix() {
        return;
    }
    let (dir, _handle, _listeners) = listening_sockets("host-root-unix-sockets");
    // On by default under the host's own root, asked for on an empty root.
    for builder in [
        Cage::builder().host_rootfs(),
        common::host_userland().landlock_resolve_unix(true),
    ] {
        let seen = probe_connections(
            builder.landlock_fs(FsAccess::RESOLVE_UNIX, "/tmp/s/granted"),
            &dir,
        );
        assert_eq!(seen["/tmp/s/granted/sock"], "ok", "{seen:?}");
        assert_eq!(seen["/tmp/s/other/sock"], "errno 13", "{seen:?}");
        assert_eq!(seen["own"], "ok", "{seen:?}");
    }
    // Turned off, every socket in view answers.
    let seen = probe_connections(
        Cage::builder().host_rootfs().landlock_resolve_unix(false),
        &dir,
    );
    assert_eq!(seen["/tmp/s/other/sock"], "ok", "{seen:?}");
    let report = Cage::builder()
        .host_rootfs()
        .command("/bin/true")
        .build()
        .expect("a valid sandbox configuration")
        .resolved_inputs()
        .hardening;
    assert!(
        matches!(
            report,
            ferroday_cage::ResolvedHardening::Applied {
                landlock_resolve_unix: true,
                ..
            }
        ),
        "{report:?}"
    );
}

#[cfg(feature = "hardening")]
#[test]
fn the_unix_socket_restriction_leaves_a_link_across_directories_allowed() {
    if !common::require::userns() || !common::landlock_resolve_unix() {
        return;
    }
    // The host's own root applies the unix-socket restriction, a filesystem
    // right, and with no file grant beside it the domain is to refuse nothing
    // else of the filesystem: a link from one directory into another, which
    // the kernel refuses under such a domain unless a rule grants it, goes
    // through. `ln` makes the one call and has no other way to do it.
    let work = common::scratch_dir("host-root-reparent");
    for made in ["from", "into"] {
        std::fs::create_dir(work.join(made)).expect("a directory of the test's");
    }
    std::fs::write(work.join("from/file"), b"").expect("a file of the test's");
    let place = work.to_str().expect("a UTF-8 scratch path");
    let (ok, printed) = run(
        Cage::builder().host_rootfs().bind(&work, &work),
        &format!("ln {place}/from/file {place}/into/link"),
    );
    assert!(ok, "{printed}");
    assert!(work.join("into/link").is_file(), "the link is made");
}

#[test]
fn named_nameservers_are_read_through_the_host_s_resolv_conf() {
    if !common::require::userns() {
        return;
    }
    // On a systemd-resolved host the host's `/etc/resolv.conf` links into
    // `/run`, which this root hides; the file is placed where the link leads,
    // inside the hidden path's tmpfs, so the sandbox reads it through the link.
    let Ok(leads) = std::fs::canonicalize("/etc/resolv.conf") else {
        common::require::premise_unmet("the host has no /etc/resolv.conf to read through");
        return;
    };
    let before = std::fs::read(&leads).expect("the host's resolv.conf reads");
    let (ok, printed) = run(
        Cage::builder()
            .host_rootfs()
            .nameservers(["192.0.2.53".parse().unwrap()]),
        "cat /etc/resolv.conf; echo scribble >> /etc/resolv.conf || echo refused",
    );
    assert!(ok, "{printed}");
    assert!(printed.starts_with("nameserver 192.0.2.53\n"), "{printed}");
    assert!(
        printed.contains("refused"),
        "the file is read-only: {printed}"
    );
    assert_eq!(
        std::fs::read(&leads).expect("the host's resolv.conf reads"),
        before,
        "the host's own file is untouched",
    );
}
