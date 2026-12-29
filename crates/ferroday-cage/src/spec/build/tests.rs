use std::ffi::OsString;
use std::net::IpAddr;
use std::time::Duration;

use ferroday_cage_testkit::scratch::Scratch;
use rustix::fs::RawMode;
use rustix::io::Errno;
use rustix::mount::MountFlags;

use super::*;
use crate::command::BASE_PATH;
use crate::error::OverlayLayer;
use crate::idmap::testing::Scripted;
use crate::limits::{Limit, Resource};
use crate::mechanism::{self, Arrival, ManagedTarget, MountAction, NestedMap};
use crate::spec::fixture::{allocation, open_null, placed_file, sh_in};
use crate::spec::mount::{Bind, Hide, Mount, Overlay, RawMount};
use crate::spec::overlay::fixture::overlap_scratch;
use crate::spec::stdio::Stdio;

#[test]
fn build_requires_a_rootfs() {
    let err = Cage::builder().command("/bin/sh").build().unwrap_err();
    assert!(matches!(err, Error::Config(ConfigError::RootfsMissing)));
}

#[test]
fn build_rejects_a_relative_command() {
    let err = sh_in("/tmp").command("bin/sh").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::CommandNotAbsolute { .. })
    ));
}

#[test]
fn build_rejects_a_bare_command_without_path_lookup() {
    // A slash-free command is not resolved against PATH unless the caller
    // opts in; by default it is the same absolute-path error as any other
    // non-absolute command.
    let err = sh_in("/tmp").command("sh").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::CommandNotAbsolute { .. })
    ));
}

#[test]
fn path_lookup_resolves_a_bare_command_against_the_base_path() {
    // With path lookup on, a bare name builds: argv[0] stays the name and
    // the search list carries one candidate per absolute PATH directory.
    let cage = sh_in("/tmp")
        .command("sh")
        .path_lookup(true)
        .build()
        .expect("a bare command builds under path lookup");
    assert_eq!(cage.plan.program, CString::new("sh").unwrap());
    assert_eq!(
        cage.plan.program_search,
        [
            "/usr/local/sbin/sh",
            "/usr/local/bin/sh",
            "/usr/sbin/sh",
            "/usr/bin/sh",
            "/sbin/sh",
            "/bin/sh",
        ]
        .map(|path| CString::new(path).unwrap()),
    );
}

#[test]
fn path_lookup_still_rejects_a_relative_path_with_a_slash() {
    // Path lookup resolves bare names only; a relative path that names a
    // location is never searched and stays an absolute-path error.
    let err = sh_in("/tmp")
        .command("bin/sh")
        .path_lookup(true)
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::CommandNotAbsolute { .. })
    ));
}

#[test]
fn path_lookup_leaves_an_absolute_command_unsearched() {
    // An absolute command is executed directly even under path lookup: no
    // search list, so the exact path is what runs.
    let cage = sh_in("/tmp")
        .command("/bin/sh")
        .path_lookup(true)
        .build()
        .expect("an absolute command builds");
    assert!(cage.plan.program_search.is_empty());
}

#[test]
fn path_lookup_follows_a_caller_set_path() {
    // The search uses the command's effective PATH, so a PATH the caller
    // set through env drives resolution, and relative or empty entries are
    // skipped rather than resolved against the working directory.
    let cage = sh_in("/tmp")
        .command("make")
        .path_lookup(true)
        .env("PATH", "/opt/bin::relative:/usr/bin")
        .build()
        .expect("a bare command builds under a caller PATH");
    assert_eq!(
        cage.plan.program_search,
        ["/opt/bin/make", "/usr/bin/make"].map(|path| CString::new(path).unwrap()),
    );
}

#[test]
fn path_lookup_rejects_a_path_with_nothing_to_search() {
    // Skipping every entry leaves no candidate. Executing the bare name
    // instead would resolve it against the sandbox's working directory,
    // which is exactly what path lookup is defined not to do.
    let err = sh_in("/tmp")
        .command("make")
        .path_lookup(true)
        .env("PATH", "relative:")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::SearchPathUnusable { path }) => {
            assert_eq!(path, OsStr::new("relative:"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn an_empty_command_names_no_command_at_all() {
    // Every check below reads an empty path as something else: it carries
    // no slash, so a path lookup takes it for a bare name, and joining it
    // onto a `PATH` entry yields that entry -- so the search finds a list of
    // directories and refuses nothing, deferring an `execve` of a directory
    // to launch. It is the absence of a command, and is reported as one.
    for builder in [
        sh_in("/tmp").command("").path_lookup(true),
        sh_in("/tmp").command(""),
    ] {
        assert!(
            matches!(
                builder.build().unwrap_err(),
                Error::Config(ConfigError::CommandMissing),
            ),
            "an empty command must not build",
        );
    }
}

#[test]
fn a_dot_or_dot_dot_command_is_a_relative_path_rather_than_a_name() {
    // Neither carries a slash, and neither is a name: searched, each joins
    // onto a `PATH` entry as that directory or its parent, and `execve`
    // refuses a directory only at launch. Both are refused here as the
    // relative paths they are, and the refusal does not suggest the path
    // lookup that would not help.
    for command in [".", ".."] {
        for lookup in [true, false] {
            let err = sh_in("/tmp")
                .command(command)
                .path_lookup(lookup)
                .build()
                .unwrap_err();
            let message = crate::failure::ErrorChain::new(&err).to_string();
            assert!(
                !message.contains("path lookup"),
                "{command} under path_lookup({lookup}): {message}",
            );
            match err {
                Error::Config(ConfigError::CommandNotAbsolute {
                    command: refused,
                    lookup_offered: true,
                }) => {
                    assert_eq!(refused, Path::new(command));
                }
                other => panic!("{command} under path_lookup({lookup}): {other}"),
            }
        }
    }
}

#[test]
fn path_lookup_without_a_base_or_a_path_has_nothing_to_search() {
    // The base is where `PATH` would otherwise come from. Opting out of it
    // and setting none leaves the command with no `PATH` at all, so the
    // lookup is reported rather than resolved against the base the command
    // will not carry.
    let err = sh_in("/tmp")
        .command("make")
        .path_lookup(true)
        .base_env(false)
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::SearchPathUnusable { path }) => {
            assert_eq!(path, OsStr::new(""));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn path_lookup_without_a_base_uses_the_callers_own_path() {
    // The caller's `PATH` is the command's `PATH`, so the lookup resolves
    // against exactly what the command will see.
    let cage = sh_in("/tmp")
        .command("sh")
        .path_lookup(true)
        .base_env(false)
        .env("PATH", "/sbin")
        .build()
        .unwrap();
    assert_eq!(cage.plan.program_search, [c"/sbin/sh".to_owned()]);
    assert_eq!(*cage.plan.env, [c"PATH=/sbin".to_owned()]);
}

#[test]
fn an_exact_environment_composes_no_base_underneath() {
    let cage = sh_in("/tmp").base_env(false).env("A", "b").build().unwrap();
    assert_eq!(*cage.plan.env, [c"A=b".to_owned()]);
}

#[test]
fn opting_out_of_the_managed_mounts_establishes_none_of_them() {
    // The caller's own procfs is all the plan carries: none of the managed
    // profile's mounts survive the opt-out, and the one the nested user
    // namespace's map needs is the caller's to declare.
    let cage = sh_in("/tmp")
        .managed_mounts(false)
        .bind("/proc", "/proc")
        .build()
        .unwrap();
    assert_eq!(
        cage.plan.op_labels.len(),
        1,
        "expected only the caller's own mount, got {:?}",
        cage.plan.op_labels,
    );
}

#[test]
fn opting_out_while_asking_for_a_managed_mount_is_refused() {
    // The two cannot both be honored, and silently dropping either would
    // hand back a sandbox that differs from the one described.
    let err = sh_in("/tmp")
        .managed_mounts(false)
        .mount_dev(true)
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::ManagedMountsContradiction { toggle }) => {
            assert_eq!(toggle, "mount_dev");
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn opting_out_alongside_an_explicit_off_toggle_is_not_a_contradiction() {
    // Both say the same thing, so there is nothing to refuse.
    let cage = sh_in("/tmp")
        .managed_mounts(false)
        .mount_dev(false)
        .bind("/proc", "/proc")
        .build()
        .unwrap();
    assert_eq!(cage.plan.op_labels.len(), 1);
}

#[test]
fn build_rejects_a_nul_byte_in_an_argument() {
    let err = sh_in("/tmp")
        .arg(OsStr::from_bytes(b"with\0nul"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EmbeddedNul { value }) => {
            assert_eq!(value, OsStr::from_bytes(b"with\0nul"), "the value is named");
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn a_nul_byte_is_reported_against_what_carries_it() {
    // In a variable's name it is the name that is invalid, and it is
    // reported as one, beside an empty name and one holding `=`.
    let err = sh_in("/tmp")
        .env(OsStr::from_bytes(b"NA\0ME"), "value")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EnvNameInvalid { name }) => {
            assert_eq!(name, OsStr::from_bytes(b"NA\0ME"));
        }
        other => panic!("unexpected error: {other}"),
    }
    // In its value, the value is named.
    let err = sh_in("/tmp")
        .env("NAME", OsStr::from_bytes(b"val\0ue"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EmbeddedNul { value }) => {
            assert_eq!(value, OsStr::from_bytes(b"val\0ue"));
        }
        other => panic!("unexpected error: {other}"),
    }
    // In a hostname, the hostname is what is invalid.
    let err = sh_in("/tmp")
        .hostname(OsStr::from_bytes(b"host\0name"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::HostnameInvalid { name }) => {
            assert_eq!(name, OsStr::from_bytes(b"host\0name"));
        }
        other => panic!("unexpected error: {other}"),
    }
    // In the command, the command is named.
    let err = Cage::builder()
        .rootfs("/tmp")
        .command(OsStr::from_bytes(b"/bin/s\0h"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EmbeddedNul { value }) => {
            assert_eq!(value, OsStr::from_bytes(b"/bin/s\0h"));
        }
        other => panic!("unexpected error: {other}"),
    }
    // In the `PATH` a lookup searches, it is the value that is named, not
    // a candidate the search built from it.
    let err = sh_in("/tmp")
        .command("sh")
        .path_lookup(true)
        .env("PATH", OsStr::from_bytes(b"/usr/b\0in"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EmbeddedNul { value }) => {
            assert_eq!(value, OsStr::from_bytes(b"/usr/b\0in"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn build_rejects_a_missing_rootfs_with_the_os_error() {
    let err = sh_in("/ferroday-cage/does/not/exist").build().unwrap_err();
    match err {
        Error::Config(ConfigError::RootfsUnusable { source, .. }) => {
            assert_eq!(source.raw_os_error(), Some(Errno::NOENT.raw_os_error()));
        }
        other => panic!("expected RootfsUnusable, got {other:?}"),
    }
}

#[test]
fn build_rejects_a_rootfs_that_is_not_a_directory() {
    let err = sh_in("/dev/null").build().unwrap_err();
    match err {
        Error::Config(ConfigError::RootfsUnusable { source, .. }) => {
            assert_eq!(source.raw_os_error(), Some(Errno::NOTDIR.raw_os_error()));
        }
        other => panic!("expected RootfsUnusable, got {other:?}"),
    }
}

#[test]
fn build_rejects_the_host_root_as_rootfs() {
    let err = sh_in("/").build().unwrap_err();
    assert!(matches!(err, Error::Config(ConfigError::RootfsIsHostRoot)));
}

#[test]
fn build_accepts_a_real_directory() {
    let cage = sh_in("/tmp").arg("-c").arg("true").build().unwrap();
    // The plan pins the canonicalized rootfs; its debug form names the
    // frozen program.
    assert!(format!("{cage:?}").contains("/bin/sh"));
}

#[test]
fn an_empty_root_plans_no_placeholders() {
    // A file bind's target is created in the root, which for an empty
    // root is the sandbox's own and leaves nothing on the host to remove.
    let source = Scratch::new("empty-root-placeholders");
    std::fs::write(source.join("file"), b"").unwrap();
    let cage = Cage::builder()
        .empty_rootfs()
        .bind_ro(source.join("file"), "/etc/file")
        .command("/bin/sh")
        .build()
        .expect("a valid sandbox configuration");
    assert!(matches!(cage.plan.root, RootPlan::Empty));
    assert!(cage.plan.managed_placeholders.is_empty());
    assert!(cage.plan.ops.iter().any(|op| op.create_file.is_some()));
}

#[test]
fn a_symlink_is_validated_at_build() {
    let build = |target: &OsStr, path: &str| {
        Cage::builder()
            .empty_rootfs()
            .symlink(target, path)
            .command("/bin/sh")
            .build()
    };
    let long = OsString::from("a".repeat(mechanism::bounds::LINK_BUF));
    for target in [OsStr::new(""), long.as_os_str()] {
        let err = build(target, "/bin").unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::SymlinkTargetInvalid { .. })),
            "{err}"
        );
    }
    for path in ["/", "bin", "/usr/../bin"] {
        let err = build(OsStr::new("usr/bin"), path).unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::MountTargetInvalid { .. })),
            "{path}: {err}"
        );
    }
    // The longest target a link can hold is accepted.
    let longest = OsString::from("a".repeat(mechanism::bounds::LINK_BUF - 1));
    build(&longest, "/bin").expect("a target one short of the buffer fits");
}

#[test]
fn a_built_cage_clones_its_frozen_plan() {
    let cage = sh_in("/tmp").arg("-c").arg("true").build().unwrap();
    let clone = cage.clone();
    // The clone is an independent copy carrying the same frozen program
    // and arguments; the original is untouched and both remain usable.
    assert_eq!(clone.plan.program, cage.plan.program);
    assert_eq!(clone.plan.args, cage.plan.args);
    assert!(matches!(
        (&clone.plan.root, &cage.plan.root),
        (
            RootPlan::Bind { rootfs: cloned, .. },
            RootPlan::Bind { rootfs: original, .. },
        ) if cloned == original
    ));
}

#[test]
fn clear_args_drops_prior_arguments_for_a_unit_override() {
    // The composition a profile-driven consumer performs: a builder that
    // already carries a command and arguments — as if deserialized from a
    // profile — has its command replaced as a unit. clear_args drops the
    // profile's arguments so the new command does not inherit them.
    let cage = sh_in("/tmp")
        .args(["-c", "profile default"])
        .clear_args()
        .command("/bin/echo")
        .arg("override")
        .build()
        .unwrap();
    assert!(format!("{cage:?}").contains("/bin/echo"));
    let args: Vec<&str> = cage
        .plan
        .args
        .iter()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    assert_eq!(args, ["override"]);
}

#[test]
fn build_rejects_a_missing_bind_source() {
    let err = sh_in("/tmp")
        .bind("/ferroday-cage/no/such/source", "/data")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::BindSourceUnusable { source, .. }) => {
            assert_eq!(source.raw_os_error(), Some(Errno::NOENT.raw_os_error()));
        }
        other => panic!("expected BindSourceUnusable, got {other:?}"),
    }
}

#[test]
fn build_rejects_a_relative_bind_target() {
    let err = sh_in("/tmp").bind("/etc", "data").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::MountTargetInvalid { .. })
    ));
}

#[test]
fn build_rejects_the_root_as_bind_target() {
    let err = sh_in("/tmp").bind("/etc", "/").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::MountTargetInvalid { .. })
    ));
}

#[test]
fn build_rejects_dot_dot_in_a_bind_target() {
    let err = sh_in("/tmp")
        .bind("/etc", "/data/../escape")
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::MountTargetInvalid { .. })
    ));
}

#[test]
fn build_rejects_a_relative_workdir() {
    let err = sh_in("/tmp").current_dir("srv").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::WorkdirNotAbsolute { .. })
    ));
}

/// A working directory is a configured absolute path, held to the rule
/// every other one is: plain components, with `.` and repeated slashes
/// normalized away and a `..` refused.
#[test]
fn a_workdir_is_held_to_the_absolute_path_rule() {
    let err = sh_in("/tmp")
        .current_dir("/build/../etc")
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::WorkdirNotAbsolute { .. })),
        "{err}",
    );
    let workdir = |path: &str| {
        sh_in("/tmp")
            .current_dir(path)
            .build()
            .unwrap()
            .plan
            .workdir
            .clone()
    };
    assert_eq!(workdir("/build").as_deref(), Some(c"/build"));
    assert_eq!(workdir("/"), None);
    assert_eq!(workdir("/."), None, "the root, however it is spelled");
}

#[test]
fn build_rejects_an_empty_hostname() {
    let err = sh_in("/tmp").hostname("").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::HostnameInvalid { .. })
    ));
}

#[test]
fn build_rejects_an_overlong_hostname() {
    let err = sh_in("/tmp").hostname("h".repeat(65)).build().unwrap_err();
    match err {
        Error::Config(ConfigError::HostnameInvalid { name }) => {
            assert_eq!(
                name,
                OsString::from("h".repeat(65)),
                "the hostname is named"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn build_rejects_an_env_name_with_equals() {
    let err = sh_in("/tmp").env("NAME=EXTRA", "v").build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::EnvNameInvalid { .. })
    ));
}

#[test]
fn the_environment_is_the_base_plus_overrides_sorted() {
    let cage = sh_in("/tmp")
        .env("ZED", "last")
        .env("PATH", "/custom")
        .build()
        .unwrap();
    let env: Vec<&str> = cage
        .plan
        .env
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(env, ["HOME=/root", "PATH=/custom", "ZED=last"]);
}

/// `HOME` follows the identity the command runs as: root's home for uid 0
/// of the namespace, and none from the library for any other, which the
/// caller's own `HOME` then supplies.
#[test]
fn home_follows_the_command_s_identity() {
    let env = |builder: CageBuilder| -> Vec<String> {
        builder
            .build()
            .unwrap()
            .plan
            .env
            .iter()
            .map(|entry| entry.to_str().unwrap().to_owned())
            .collect()
    };
    let path = format!("PATH={BASE_PATH}");
    assert_eq!(env(sh_in("/tmp")), ["HOME=/root", path.as_str()]);
    assert_eq!(
        env(sh_in("/tmp").run_as(Identity::new(0, 0))),
        ["HOME=/root", path.as_str()]
    );
    assert_eq!(
        env(sh_in("/tmp").present_as(PresentedIdentity::Ids {
            uid: 1000,
            gid: 1000
        })),
        [path.as_str()]
    );
    assert_eq!(
        env(sh_in("/tmp")
            .present_as(PresentedIdentity::Ids {
                uid: 1000,
                gid: 1000
            })
            .env("HOME", "/home/user")),
        ["HOME=/home/user", path.as_str()]
    );
    assert!(env(sh_in("/tmp").base_env(false)).is_empty());
}

#[test]
fn the_default_profile_mounts_proc_dev_and_tmp() {
    let cage = sh_in("/tmp").build().unwrap();
    assert!(cage.plan.op_labels.contains(&"/proc".to_string()));
    assert!(cage.plan.op_labels.contains(&"/dev".to_string()));
    assert!(cage.plan.op_labels.contains(&"/tmp".to_string()));
    // Isolated network: no resolv.conf bind.
    assert!(
        !cage
            .plan
            .op_labels
            .contains(&"/etc/resolv.conf".to_string())
    );
    assert!(cage.plan.configure_loopback);
}

#[test]
fn the_managed_filesystems_are_reported_as_mount_states_them() {
    // The launch makes them through the mount API, and the record states
    // them as the flags and data string `mount(2)` takes, as it does a raw
    // mount: what a hand-built profile spells to get the same mounts.
    let mounts = sh_in("/tmp").build().unwrap().resolved_inputs().mounts;
    let fresh = |at: &str| {
        mounts
            .iter()
            .find(|mount| mount.get_target() == Path::new(at))
            .cloned()
            .unwrap_or_else(|| panic!("no mount at {at}: {mounts:?}"))
    };
    // MS_NOSUID | MS_NODEV for each tmpfs, and MS_NOEXEC for the one that
    // holds mount points and links alone.
    for (at, flags, data) in [
        ("/dev", 0xe, "mode=0755,size=1048576,nr_inodes=1024"),
        ("/dev/shm", 0x6, "mode=1777"),
        ("/tmp", 0x6, "mode=1777"),
    ] {
        assert_eq!(
            fresh(at),
            crate::ResolvedMount::Tmpfs {
                target: PathBuf::from(at),
                flags,
                data: data.to_string(),
            },
        );
    }
    assert_eq!(
        fresh("/dev/pts"),
        crate::ResolvedMount::Devpts {
            target: PathBuf::from("/dev/pts"),
            data: "newinstance,ptmxmode=0666,mode=0620".to_string(),
        },
    );
}

/// The data string the build states for the tmpfs at `at`.
fn tmpfs_data(builder: CageBuilder, at: &str) -> String {
    let mounts = builder.build().unwrap().resolved_inputs().mounts;
    mounts
        .into_iter()
        .find_map(|mount| match mount {
            crate::ResolvedMount::Tmpfs { target, data, .. } if target == Path::new(at) => {
                Some(data)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no tmpfs at {at}"))
}

#[test]
fn a_size_holds_the_managed_tmpfs_it_names_and_no_other() {
    let sized = sh_in("/tmp").tmp_size(1 << 20);
    // 256 pages of content, and 1,024 entries more.
    assert_eq!(
        tmpfs_data(sized.clone(), "/tmp"),
        "mode=1777,size=1048576,nr_inodes=1280",
    );
    assert_eq!(tmpfs_data(sized, "/dev/shm"), "mode=1777");

    let sized = sh_in("/tmp").shm_size(4097);
    // Two pages hold 4,097 bytes.
    assert_eq!(
        tmpfs_data(sized.clone(), "/dev/shm"),
        "mode=1777,size=4097,nr_inodes=1026",
    );
    assert_eq!(tmpfs_data(sized, "/tmp"), "mode=1777");
}

#[test]
fn a_size_no_tmpfs_is_held_to_is_refused() {
    let largest = i64::MAX as u64;
    for size in [0, largest + 1, u64::MAX] {
        for (builder, name) in [
            (sh_in("/tmp").tmp_size(size), "tmp_size"),
            (sh_in("/tmp").shm_size(size), "shm_size"),
        ] {
            match builder.build().unwrap_err() {
                Error::Config(ConfigError::TmpfsSizeInvalid {
                    setting,
                    size: refused,
                    ..
                }) => assert_eq!((setting, refused), (name, size)),
                other => panic!("unexpected error: {other}"),
            }
        }
    }
    // The largest a target whose pages it can count takes, its entries held to
    // the most the kernel reads.
    if cfg!(target_pointer_width = "64") {
        assert_eq!(
            tmpfs_data(sh_in("/tmp").tmp_size(largest), "/tmp"),
            format!(
                "mode=1777,size={largest},nr_inodes={}",
                (1_u64 << 51) + 1024
            ),
        );
    }
}

#[test]
fn a_size_for_a_tmpfs_that_is_not_mounted_is_refused() {
    for (builder, expected) in [
        (
            sh_in("/tmp").mount_tmp(false).tmp_size(4096),
            ("tmp_size", "mount_tmp"),
        ),
        (
            sh_in("/tmp").mount_dev(false).shm_size(4096),
            ("shm_size", "mount_dev"),
        ),
    ] {
        match builder.build().unwrap_err() {
            Error::Config(ConfigError::TmpfsSizeContradiction { setting, toggle }) => {
                assert_eq!((setting, toggle), expected);
            }
            other => panic!("unexpected error: {other}"),
        }
    }
    // Declining the whole profile contradicts it as the other settings do.
    for (builder, expected) in [
        (sh_in("/tmp").tmp_size(4096), "tmp_size"),
        (sh_in("/tmp").shm_size(4096), "shm_size"),
    ] {
        match builder.managed_mounts(false).build().unwrap_err() {
            Error::Config(ConfigError::ManagedMountsContradiction { toggle }) => {
                assert_eq!(toggle, expected);
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}

/// Whether the build of `builder` settles on the mount filter.
fn mount_filter(builder: CageBuilder) -> bool {
    builder
        .command("/bin/sh")
        .build()
        .expect("a valid sandbox configuration")
        .plan
        .mount_filter
}

/// A tree holding a directory `d`, with a file `f` in it, and a file `f`, for a
/// sandbox's mounts to stand in.
fn mounted_tree(name: &str) -> Scratch {
    let tree = Scratch::new(name);
    std::fs::create_dir(tree.join("d")).unwrap();
    std::fs::write(tree.join("d/f"), b"").unwrap();
    std::fs::write(tree.join("f"), b"").unwrap();
    tree
}

#[test]
fn every_mount_inside_a_writable_bind_rests_on_a_name() {
    let tree = mounted_tree("mount-filter-bound");
    let file = tree.join("f");
    let place = tree.to_str().expect("a UTF-8 scratch path");
    for root in [
        Cage::builder().rootfs("/tmp"),
        Cage::builder().empty_rootfs(),
        Cage::builder().host_rootfs(),
    ] {
        // The host's own root takes a target the host holds.
        let at = if root.get_host_rootfs() {
            place
        } else {
            "/work"
        };
        let path = |leaf: &str| format!("{at}/{leaf}");
        let bound = || root.clone().bind(&*tree, at);
        assert!(!mount_filter(root.clone()));
        assert!(!mount_filter(bound()));
        assert!(mount_filter(bound().read_only(path("f"))));
        assert!(mount_filter(bound().hide(path("f"))));
        assert!(mount_filter(bound().bind_ro(&file, path("f"))));
        assert!(mount_filter(bound().bind(&*tree, path("d"))));
        let tmpfs = RawMount::new(path("d")).fstype("tmpfs");
        assert!(mount_filter(bound().raw_mount(tmpfs)));
        assert!(!mount_filter(bound().hide(path("f")).mount_filter(false)));
        // A bind over the whole of one bound read-only is as writable as any.
        let inner = || root.clone().bind_ro(&*tree, at).bind(&*tree, path("d"));
        assert!(!mount_filter(inner()));
        assert!(mount_filter(inner().hide(path("d/f"))));
        // A read-only bind's names are nobody's to change in the sandbox, and a
        // tmpfs's are the sandbox's own.
        let read_only = || root.clone().bind_ro(&*tree, at);
        assert!(!mount_filter(read_only().bind_ro(&file, path("f"))));
        assert!(!mount_filter(read_only().hide(path("f"))));
        let scratch = RawMount::new(at).fstype("tmpfs");
        assert!(!mount_filter(
            root.clone().raw_mount(scratch).bind_ro(&file, path("f"))
        ));
    }
}

#[test]
fn a_mount_rests_on_a_name_of_the_root_where_it_takes_something_from_it() {
    let tree = mounted_tree("mount-filter-root");
    let file = tree.join("f");
    // A writable root holds names of its own to keep from the command, and the
    // mount points the launch makes in it for what the profile brings are not
    // among them.
    let rooted = || Cage::builder().rootfs(&*tree);
    assert!(mount_filter(rooted().hide("/f")));
    assert!(mount_filter(rooted().read_only("/f")));
    assert!(!mount_filter(rooted().bind_ro(&file, "/etc/f")));
    assert!(!mount_filter(rooted().bind(&*tree, "/work")));
    // An empty root is the sandbox's own, and the host's is read-only, its
    // default hides among what nobody can rename.
    assert!(!mount_filter(Cage::builder().empty_rootfs().hide("/f")));
    assert!(!mount_filter(Cage::builder().host_rootfs().hide("/etc")));
    // Nor can the command rename anything in a root made read-only to it.
    let read_only = || rooted().read_only_rootfs(true);
    assert!(!mount_filter(read_only().hide("/f")));
    // What a bind over it brings is writable as before.
    assert!(mount_filter(
        read_only().bind(&*tree, "/work").hide("/work/f")
    ));
    // A path made read-only is held wherever it leads, so it counts anywhere.
    assert!(mount_filter(read_only().read_only("/f")));
    assert!(mount_filter(
        Cage::builder().host_rootfs().read_only("/etc")
    ));
}

/// A sandbox on an empty root whose writable mounts run nothing.
fn noexec_writable() -> CageBuilder {
    Cage::builder()
        .empty_rootfs()
        .noexec_writable(true)
        .command("/bin/sh")
}

#[test]
fn writable_mounts_that_run_nothing_refuse_the_settings_that_leave_one_that_does() {
    let refused = |builder: CageBuilder| match builder.build().unwrap_err() {
        Error::Config(ConfigError::NoexecWritableContradiction { setting }) => setting,
        other => panic!("unexpected error: {other}"),
    };
    let plain = || sh_in("/tmp").noexec_writable(true);
    assert_eq!(refused(plain()), "read_only_rootfs");
    let layers = || Overlay::new().lower("/srv/base").upper("/srv/upper");
    assert_eq!(refused(plain().overlay(layers())), "read_only_rootfs");
    for builder in [
        plain().read_only_rootfs(true),
        noexec_writable(),
        noexec_writable().host_rootfs(),
    ] {
        assert_eq!(refused(builder.clone().mount_filter(false)), "mount_filter");
        // Asked for by name, the filter is only what the setting installs.
        assert!(mount_filter(builder.clone().mount_filter(true)));
        assert!(mount_filter(builder));
    }
    // With no root at all, that is the fault.
    let rootless = Cage::builder().noexec_writable(true).command("/bin/sh");
    assert!(matches!(
        rootless.build().unwrap_err(),
        Error::Config(ConfigError::RootfsMissing)
    ));
}

#[test]
fn writable_mounts_that_run_nothing_take_a_raw_mount_that_says_so() {
    use rustix::mount::MountFlags;
    const REMOUNT: u64 = crate::mechanism::MS_REMOUNT as u64;
    const MOVE: u64 = 0x2000;
    /// `MS_MGC_VAL`, which the kernel discards.
    const MAGIC: u64 = 0xC0ED_0000;
    let [noexec, read_only, bind, private] = [
        MountFlags::NOEXEC.bits(),
        MountFlags::RDONLY.bits(),
        MountFlags::BIND.bits(),
        rustix::mount::MountPropagationFlags::PRIVATE.bits(),
    ]
    .map(u64::from);
    let build = |builder: CageBuilder, flags: u64| {
        let raw = RawMount::new("/scratch").source("/tmp").fstype("tmpfs");
        builder.raw_mount(raw.flags(flags)).build()
    };
    for flags in [
        noexec,
        read_only,
        MAGIC | noexec,
        REMOUNT | noexec,
        REMOUNT | bind | noexec,
        private,
    ] {
        build(noexec_writable(), flags).unwrap_or_else(|err| panic!("{flags:#x}: {err}"));
    }
    for flags in [
        0,
        MAGIC,
        MAGIC | private,
        bind,
        bind | noexec,
        bind | read_only | noexec,
        MOVE | noexec,
        REMOUNT,
        REMOUNT | bind | read_only,
    ] {
        match build(noexec_writable(), flags).unwrap_err() {
            Error::Config(ConfigError::NoexecWritableRawMount { target, .. }) => {
                assert_eq!(target, Path::new("/scratch"), "{flags:#x}");
            }
            other => panic!("{flags:#x}: unexpected error: {other}"),
        }
        build(noexec_writable().noexec_writable(false), flags)
            .unwrap_or_else(|err| panic!("{flags:#x}: {err}"));
    }
}

/// Where the build of `builder` finds a host path the command could write and
/// run: the path, where it is written and where it is run.
fn aliased(builder: CageBuilder) -> Option<(PathBuf, PathBuf, PathBuf)> {
    match builder.build() {
        Ok(_) => None,
        Err(Error::Config(ConfigError::NoexecWritableAliased {
            path,
            written_at,
            run_at,
        })) => Some((path, written_at, run_at)),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn a_directory_in_view_writable_and_executable_is_refused() {
    let tree = mounted_tree("noexec-alias");
    let found = |path: &str, written_at: &str, run_at: &str| {
        let path = match path {
            "" => tree.to_path_buf(),
            path => tree.join(path),
        };
        Some((path, PathBuf::from(written_at), PathBuf::from(run_at)))
    };
    let work = || noexec_writable().bind(&*tree, "/work");

    // The same directory, a directory within a writable one, a writable
    // directory within one, and a file, in either order.
    assert_eq!(aliased(work()), None);
    assert_eq!(
        aliased(work().bind_ro(&*tree, "/opt")),
        found("", "/work", "/opt")
    );
    // A read-only bind that runs nothing itself is no second view.
    let input = Bind::new(&*tree, "/opt").read_only(true).noexec(true);
    assert_eq!(aliased(work().mount(Mount::Bind(input))), None);
    assert_eq!(
        aliased(
            noexec_writable()
                .bind_ro(&*tree, "/opt")
                .bind(&*tree, "/work")
        ),
        found("", "/work", "/opt")
    );
    assert_eq!(
        aliased(work().bind_ro(tree.join("d"), "/opt")),
        found("d", "/work/d", "/opt")
    );
    let within = || {
        noexec_writable()
            .bind(tree.join("d"), "/work")
            .bind_ro(&*tree, "/opt")
    };
    assert_eq!(aliased(within()), found("d", "/work", "/opt/d"));
    assert_eq!(
        aliased(work().bind_ro(tree.join("f"), "/opt/f")),
        found("f", "/work/f", "/opt/f")
    );
    // Two writable views run nothing, and two read-only ones are not written.
    assert_eq!(aliased(work().bind(&*tree, "/opt")), None);
    let read_only = noexec_writable()
        .bind_ro(&*tree, "/a")
        .bind_ro(&*tree, "/b");
    assert_eq!(aliased(read_only), None);
    // A sibling whose name begins alike is another directory.
    std::fs::create_dir(tree.join("dd")).unwrap();
    let siblings = noexec_writable()
        .bind(tree.join("d"), "/work")
        .bind_ro(tree.join("dd"), "/opt");
    assert_eq!(aliased(siblings), None);

    // What covers either view leaves one.
    assert_eq!(aliased(work().bind_ro(tree.join("d"), "/work/d")), None);
    assert_eq!(aliased(work().bind_ro(&*tree, "/opt").hide("/opt")), None);
    assert_eq!(aliased(within().hide("/opt/d")), None);
    assert_eq!(
        aliased(work().bind_ro(&*tree, "/opt").hide("/opt/d")),
        found("", "/work", "/opt")
    );
    // A mount made before the view it would cover covers nothing.
    let early = noexec_writable()
        .hide("/opt/d")
        .bind(tree.join("d"), "/work")
        .bind_ro(&*tree, "/opt");
    assert_eq!(aliased(early), found("d", "/work", "/opt/d"));
    // Without the setting nothing is asked.
    let open = work().bind_ro(&*tree, "/opt").noexec_writable(false);
    assert_eq!(aliased(open), None);
}

#[test]
fn a_directory_of_the_root_in_view_writable_is_refused_where_the_root_shows_it() {
    let tree = mounted_tree("noexec-alias-root");
    let place = tree.to_path_buf();
    let rooted = |root: &Path| noexec_writable().rootfs(root).read_only_rootfs(true);
    // A part of the root bound over itself, and elsewhere.
    assert_eq!(aliased(rooted(&tree).bind(tree.join("d"), "/d")), None);
    assert_eq!(
        aliased(rooted(&tree).bind(tree.join("d"), "/work")),
        Some((place.join("d"), "/work".into(), "/d".into()))
    );
    // A writable directory that holds the root.
    let parent = place.parent().unwrap().to_path_buf();
    let name = place.file_name().unwrap();
    assert_eq!(
        aliased(rooted(&tree).bind(&parent, "/work")),
        Some((place.clone(), Path::new("/work").join(name), "/".into()))
    );

    // The host's own root, with the tree at its own path.
    let host = || noexec_writable().host_rootfs();
    assert_eq!(aliased(host().bind(&*tree, &place)), None);
    // What the root shows is run there, and what it hides is in view at the bind
    // alone.
    assert_eq!(
        aliased(host().bind("/etc", "/tmp/work")),
        Some(("/etc".into(), "/tmp/work".into(), "/etc".into()))
    );
    assert_eq!(aliased(host().bind("/home", "/tmp/work")), None);
}

/// The probe for an overlay's support writes in the directory the upper goes in,
/// so the directory's own times say whether a build asked: once for each
/// filesystem of its uppers, and not at all where its caller had.
#[test]
fn a_build_probes_a_filesystem_for_an_overlay_once() {
    let scratch = Scratch::new("overlay-probed-once");
    if !ferroday_cage_testkit::require::overlay(&scratch) {
        return;
    }
    let base = scratch.join("base");
    std::fs::create_dir(&base).unwrap();
    let [first, second] = ["first", "second"].map(|name| scratch.join(name));
    // The layers are there before the build, so the probe is all that writes
    // beside them.
    for parent in [&first, &second] {
        std::fs::create_dir_all(parent.join("upper")).unwrap();
        std::fs::create_dir_all(parent.join(".upper.work")).unwrap();
    }
    let long_ago = std::time::SystemTime::UNIX_EPOCH;
    let probed = |builder: CageBuilder| {
        for parent in [&first, &second] {
            std::fs::File::open(parent)
                .and_then(|dir| dir.set_modified(long_ago))
                .unwrap();
        }
        builder.build().expect("the overlays build");
        [&first, &second]
            .map(|parent| std::fs::metadata(parent).unwrap().modified().unwrap() != long_ago)
    };
    let rooted = || sh_in("/tmp").overlay_rootfs(&base, first.join("upper"));
    let both = |builder: CageBuilder| {
        builder.overlay_at(
            "/work",
            Overlay::new().lower(&base).upper(second.join("upper")),
        )
    };
    assert_eq!(probed(rooted()), [true, false]);
    assert_eq!(probed(both(rooted())), [true, false]);

    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    {
        assert_eq!(probed(rooted().overlay_probed()), [false, false]);
        assert_eq!(probed(both(rooted().overlay_probed())), [false, false]);
        // What was said of one root is not said of the next.
        assert_eq!(
            probed(
                rooted()
                    .overlay_probed()
                    .overlay_rootfs(&base, second.join("upper"))
            ),
            [false, true]
        );
    }
}

#[test]
fn an_overlay_s_upper_is_written_and_a_root_s_layers_are_run() {
    let scratch = Scratch::new("noexec-alias-overlay");
    let [base, upper, mounted] = ["base", "upper", "mounted"].map(|name| scratch.join(name));
    for layer in [&base, &upper] {
        std::fs::create_dir_all(layer).unwrap();
    }
    if crate::host::overlay_blocker(&scratch).is_some() {
        ferroday_cage_testkit::require::OVERLAY.skip("an unprivileged overlay is unavailable");
        return;
    }
    let over =
        || noexec_writable().overlay_at("/work", Overlay::new().lower(&base).upper(&mounted));
    assert_eq!(aliased(over()), None);
    assert_eq!(
        aliased(over().bind_ro(&*scratch, "/opt")),
        Some((mounted.clone(), "/work".into(), "/opt/mounted".into()))
    );
    // Its lowers are not written.
    assert_eq!(aliased(over().bind_ro(&base, "/opt")), None);

    let root = || {
        sh_in("/tmp")
            .overlay_rootfs(&base, &upper)
            .read_only_rootfs(true)
            .noexec_writable(true)
    };
    assert_eq!(aliased(root()), None);
    for layer in [&base, &upper] {
        assert_eq!(
            aliased(root().bind(layer, "/work")),
            Some((layer.clone(), "/work".into(), "/".into()))
        );
    }
}

#[test]
fn a_read_only_root_is_recorded_where_the_root_could_be_written() {
    let root = |builder: CageBuilder| {
        let builder = builder.command("/bin/sh");
        builder.build().unwrap().resolved_inputs().root
    };
    let plain = |read_only| root(Cage::builder().rootfs("/tmp").read_only_rootfs(read_only));
    for asked in [false, true] {
        assert!(
            matches!(plain(asked), crate::ResolvedRoot::Plain { read_only, .. } if read_only == asked),
        );
    }
    // Each of the others is read-only already, and asking changes nothing.
    assert_eq!(
        root(Cage::builder().empty_rootfs().read_only_rootfs(true)),
        crate::ResolvedRoot::Empty,
    );
    assert_eq!(
        root(Cage::builder().host_rootfs().read_only_rootfs(true)),
        crate::ResolvedRoot::HostReadOnly,
    );
}

#[test]
fn a_mount_at_a_bind_s_own_target_stands_at_no_entry_of_it() {
    let tree = mounted_tree("mount-filter-own-target");
    let empty = || Cage::builder().empty_rootfs().bind(&*tree, "/work");
    assert!(!mount_filter(empty().hide("/work")));
    assert!(!mount_filter(empty().bind_ro(&*tree, "/work")));
    // Nor does one beside it.
    assert!(!mount_filter(empty().bind_ro(&*tree, "/work-beside")));
    // The bind it covers is inside another here.
    assert!(mount_filter(
        empty().bind(&*tree, "/work/d").bind_ro(&*tree, "/work/d")
    ));
}

#[test]
fn a_mount_through_a_link_rests_on_a_name_wherever_a_tree_is_writable() {
    let tree = mounted_tree("mount-filter-link");
    let linked = |builder: CageBuilder| builder.symlink("/work/d", "/d").hide("/d/f");
    assert!(mount_filter(linked(
        Cage::builder().empty_rootfs().bind(&*tree, "/work")
    )));
    assert!(mount_filter(linked(Cage::builder().rootfs(&*tree))));
    assert!(!mount_filter(linked(
        Cage::builder().empty_rootfs().bind_ro(&*tree, "/work")
    )));
}

#[test]
fn a_mount_named_through_a_link_of_the_root_rests_where_the_link_leads() {
    // A root whose `lib` leads to `usr/lib`, as a merged-usr root's does.
    let root = Scratch::new("mount-filter-root-link");
    std::fs::create_dir_all(root.join("usr/lib/app")).unwrap();
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
    let upper = Scratch::new("mount-filter-root-link-upper");
    let tree = mounted_tree("mount-filter-root-link-bound");
    let file = tree.join("f");
    for rooted in [
        Cage::builder().rootfs(&*root),
        Cage::builder().overlay_rootfs(&*root, &*upper),
    ] {
        // A target named through the link stands in the tree bound where the
        // link leads, and one named plainly in a tree bound through the link.
        let bound = || rooted.clone().bind(&*tree, "/usr/lib/app");
        assert!(!mount_filter(bound()));
        assert!(mount_filter(bound().bind_ro(&file, "/lib/app/f")));
        let through = || rooted.clone().bind(&*tree, "/lib/app");
        assert!(!mount_filter(through()));
        assert!(mount_filter(through().bind_ro(&file, "/usr/lib/app/f")));
        // The latest mount above it is the tree it is in: a filesystem of the
        // sandbox's own over the bound tree has no name to lose.
        let over = RawMount::new("/usr/lib/app").fstype("tmpfs");
        assert!(!mount_filter(
            bound().raw_mount(over).bind_ro(&file, "/lib/app/f")
        ));
        // A tree bound read-only has no name to lose, and a writable one
        // elsewhere is not the one the target is in.
        let read_only = || rooted.clone().bind_ro(&*tree, "/usr/lib/app");
        assert!(!mount_filter(read_only().bind_ro(&file, "/lib/app/f")));
        let elsewhere = || rooted.clone().bind(&*tree, "/work");
        assert!(!mount_filter(elsewhere().bind_ro(&file, "/lib/app/f")));
    }
    // A link the root cannot be followed through is taken to lead into
    // whatever tree the profile brings writable.
    std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
    let looped = || Cage::builder().rootfs(&*root).bind(&*tree, "/work");
    assert!(mount_filter(looped().bind_ro(&file, "/loop/f")));
    assert!(!mount_filter(
        Cage::builder()
            .rootfs(&*root)
            .bind_ro(&*tree, "/work")
            .bind_ro(&file, "/loop/f")
    ));
}

#[test]
fn a_tree_bound_through_a_link_holds_the_names_beneath_it_by_either_path() {
    // A filesystem of the sandbox's own covers `d`, and a tree is bound inside
    // it through `l`, a link of the root's to `d`. The path hidden in the tree
    // by its other name is beneath the tmpfs by the paths alone, and stands in
    // the tree all the same.
    let root = Scratch::new("mount-filter-two-names");
    std::fs::create_dir(root.join("d")).unwrap();
    std::os::unix::fs::symlink("d", root.join("l")).unwrap();
    let tree = mounted_tree("mount-filter-two-names-bound");
    for (bound, hidden) in [("/l/w", "/d/w/f"), ("/d/w", "/l/w/f"), ("/d/w", "/d/w/f")] {
        let over = |tree_at: CageBuilder| {
            mount_filter(
                tree_at
                    .raw_mount(RawMount::new("/d").fstype("tmpfs"))
                    .bind(&*tree, bound)
                    .hide(hidden),
            )
        };
        // Not for the root's own sake: the tree is what is writable here.
        assert!(over(Cage::builder().rootfs(&*root)), "{bound}, {hidden}");
        let read_only = Cage::builder()
            .rootfs(&*root)
            .raw_mount(RawMount::new("/d").fstype("tmpfs"))
            .bind_ro(&*tree, bound)
            .hide(hidden);
        assert!(!mount_filter(read_only), "{bound}, {hidden}");
    }
}

#[test]
fn a_hide_through_a_link_is_required_where_the_link_leads_to_an_entry() {
    let bound = Scratch::new("required-hides-linked");
    let beside = Scratch::new("required-hides-beside");
    std::fs::create_dir(bound.join("config")).unwrap();
    std::fs::write(bound.join("config/env"), b"").unwrap();
    std::fs::write(beside.join("x"), b"").unwrap();
    for (target, name) in [
        ("/work/config/env", "absolute"),
        ("/work/config/gone", "absolute-gone"),
        ("../beside/x", "climbing"),
        ("../beside/gone", "climbing-gone"),
        ("/proc/sys/kernel/hostname", "unread"),
    ] {
        std::os::unix::fs::symlink(target, bound.join(name)).unwrap();
    }
    let hidden = |builder: CageBuilder, names: &[&str]| {
        let hides = |builder: CageBuilder, name| builder.hide(format!("/work/{name}"));
        let cage = names.iter().fold(builder, hides).build().unwrap();
        required_hides(&cage.plan.ops)
            .into_iter()
            .map(|(_, required)| required)
            .collect::<Vec<bool>>()
    };
    let builder = sh_in("/tmp")
        .bind(&*bound, "/work")
        .bind(&*beside, "/beside");
    assert_eq!(
        hidden(
            builder,
            &[
                "absolute",
                "absolute-gone",
                "climbing",
                "climbing-gone",
                "unread"
            ],
        ),
        [true, false, true, false, false],
    );
}

/// A procfs resolves `self`, and the links that lead through it, to the
/// entry of the process that reads it, so a target through one would be the
/// init's own entry and not the command's. The build refuses one wherever the
/// profile's path says so, under a fresh procfs and a bound one alike, and
/// wherever a link it reads leads there. An entry named by its process id, and
/// a name that only starts like one of them, is taken.
#[test]
fn a_target_through_a_procfs_self_is_refused() {
    let tree = Scratch::new("own-entry-links");
    std::fs::write(tree.join("file"), b"").unwrap();
    std::os::unix::fs::symlink("../proc/mounts", tree.join("mtab")).unwrap();
    std::os::unix::fs::symlink("/proc/self/environ", tree.join("environ")).unwrap();
    let refused = |builder: CageBuilder| match builder.build() {
        Err(Error::Config(ConfigError::MountTargetOwnProcess { target })) => Some(target),
        Err(other) => panic!("{other:?}"),
        Ok(_) => None,
    };
    let named = |target: &str| Some(PathBuf::from(target));
    for pid_namespace in [true, false] {
        let sh = || sh_in("/tmp").pid_namespace(pid_namespace);
        for target in [
            "/proc/self",
            "/proc/self/mountinfo",
            "/proc/thread-self/environ",
            "/proc/mounts",
            "/proc/net/dev",
        ] {
            assert_eq!(refused(sh().hide(target)), named(target), "{target}");
            assert_eq!(refused(sh().read_only(target)), named(target), "{target}");
        }
        let file = tree.join("file");
        let bound = sh().bind_ro(&file, "/proc/self/attr/x");
        assert_eq!(refused(bound), named("/proc/self/attr/x"));
        let linked = sh().symlink("/x", "/proc/self/x");
        assert_eq!(refused(linked), named("/proc/self/x"));
        for taken in [
            "/proc/1/cmdline",
            "/proc/sys/kernel",
            "/proc/selfish",
            "/proc/netx",
        ] {
            assert_eq!(refused(sh().hide(taken)), None, "{taken}");
        }
    }
    // A tmpfs over the procfs's place holds no `self`, and a procfs elsewhere
    // has one of its own.
    let tmpfs = RawMount::new("/proc").source("tmpfs").fstype("tmpfs");
    let procfs = RawMount::new("/proc2").source("proc").fstype("proc");
    let covered = sh_in("/tmp").raw_mount(tmpfs).raw_mount(procfs);
    assert_eq!(refused(covered.clone().hide("/proc/self/x")), None);
    assert_eq!(
        refused(covered.hide("/proc2/self/x")),
        named("/proc2/self/x")
    );
    // A link the build reads in a tree it binds, to a fresh procfs.
    let linked = || sh_in("/tmp").bind(&*tree, "/work");
    assert_eq!(refused(linked().hide("/work/mtab")), named("/work/mtab"));
    assert_eq!(
        refused(linked().hide("/work/environ")),
        named("/work/environ")
    );
}

#[test]
fn a_mount_rests_on_a_name_in_a_raw_mount_that_stands_elsewhere() {
    let tree = mounted_tree("mount-filter-raw");
    let file = tree.join("f");
    let over = |raw: RawMount| {
        mount_filter(
            Cage::builder()
                .empty_rootfs()
                .raw_mount(raw)
                .bind_ro(&file, "/work/f"),
        )
    };
    let raw = || RawMount::new("/work");
    let bind = u64::from(MountFlags::BIND.bits());
    assert!(over(raw().source(&*tree).flags(bind)));
    assert!(over(raw().source("overlay").fstype("overlay")));
    assert!(over(raw().fstype("fuse.sshfs")));
    for own in ["tmpfs", "ramfs", "proc", "sysfs", "cgroup2"] {
        assert!(!over(raw().fstype(own)), "{own}");
    }
    // A remount brings nothing: the target is the root's.
    let remount = u64::from(mechanism::MS_REMOUNT) | bind;
    assert!(!over(raw().flags(remount)));
}

#[test]
fn a_hide_inside_a_bound_directory_is_required_where_the_build_finds_it() {
    let dir = Scratch::new("required-hides");
    std::fs::create_dir(dir.join("config")).unwrap();
    std::fs::write(dir.join("config/secret"), b"").unwrap();
    std::os::unix::fs::symlink("nowhere", dir.join("dangling")).unwrap();
    let cage = sh_in("/tmp")
        .bind(dir.path(), "/work")
        .read_only("/work/config")
        .hide("/work/config/secret")
        .hide("/work/absent")
        .hide("/work/dangling")
        .hide("/tmp/scratch")
        .build()
        .unwrap();
    assert_eq!(
        required_hides(&cage.plan.ops),
        [
            // Present, looked up through the path made read-only above it.
            ("work/config/secret".to_string(), true),
            ("work/absent".to_string(), false),
            // A link to nothing leads nowhere at launch either.
            ("work/dangling".to_string(), false),
            // In a tmpfs of the sandbox's own.
            ("tmp/scratch".to_string(), false),
        ],
    );
}

#[test]
fn a_hide_beneath_two_binds_is_looked_up_in_the_later() {
    // The later bind stands inside the earlier one's tree, so a path beneath
    // both is in the later bind's source, whatever the earlier one's tree holds
    // at the same place.
    let outer = Scratch::new("required-hides-outer");
    let inner = Scratch::new("required-hides-inner");
    std::fs::create_dir(outer.join("inner")).unwrap();
    std::fs::write(outer.join("inner/outer-only"), b"").unwrap();
    std::fs::write(inner.join("inner-only"), b"").unwrap();
    let cage = sh_in("/tmp")
        .bind(outer.path(), "/work")
        .bind(inner.path(), "/work/inner")
        .hide("/work/inner/inner-only")
        .hide("/work/inner/outer-only")
        .build()
        .unwrap();
    assert_eq!(
        required_hides(&cage.plan.ops),
        [
            ("work/inner/inner-only".to_string(), true),
            ("work/inner/outer-only".to_string(), false),
        ],
    );
}

/// A tree with what a pattern can meet in it: `.env` at its top and deeper, a
/// directory, links and a name of another shape.
fn tree_of_names(name: &str) -> Scratch {
    let tree = Scratch::new(name);
    std::fs::create_dir_all(tree.join("app/deep/.env.d")).unwrap();
    std::fs::create_dir(tree.join("config")).unwrap();
    for file in [
        ".env",
        ".environment",
        "env",
        "app/.env.local",
        "app/deep/key.pem",
        "app/deep/.env.d/one",
        "config/values",
    ] {
        std::fs::write(tree.join(file), b"").unwrap();
    }
    std::os::unix::fs::symlink("../config/values", tree.join("app/.env")).unwrap();
    std::os::unix::fs::symlink("nowhere", tree.join("config/.env")).unwrap();
    std::os::unix::fs::symlink("../config", tree.join("app/config")).unwrap();
    tree
}

/// The hides a build of `builder` settles on, by target.
fn hides_of(builder: CageBuilder) -> Vec<String> {
    let cage = builder.build().unwrap();
    assert_eq!(cage.plan.ops.len(), cage.plan.op_labels.len());
    let hides = required_hides(&cage.plan.ops).into_iter();
    hides.map(|(target, _)| target).collect()
}

/// The refusal of `builder`'s configuration.
fn refused(builder: CageBuilder) -> ConfigError {
    match builder.build().unwrap_err() {
        Error::Config(err) => err,
        other => panic!("expected a refused configuration, got {other:?}"),
    }
}

#[test]
fn a_hide_by_pattern_hides_every_entry_of_the_name_at_any_depth() {
    let tree = tree_of_names("matching-names");
    let cage = sh_in("/tmp")
        .bind(tree.path(), "/work")
        .hide_matching("/work", [".env", ".env.*", "*.pem"])
        .build()
        .unwrap();
    assert_eq!(
        required_hides(&cage.plan.ops),
        [
            // Each was found, so a launch that does not find it fails.
            // `.environment`, `env` and the link to nothing are not hidden, a
            // link is where it leads somewhere, and the directory is hidden
            // whole.
            ("work/.env".to_string(), true),
            ("work/app/.env".to_string(), true),
            ("work/app/.env.local".to_string(), true),
            ("work/app/deep/.env.d".to_string(), true),
            ("work/app/deep/key.pem".to_string(), true),
        ],
    );
}

#[test]
fn a_hide_by_pattern_sees_the_mounts_before_it_and_not_those_after() {
    let tree = tree_of_names("matching-order");
    let over = Scratch::new("matching-order-over");
    std::fs::write(over.join("other.pem"), b"").unwrap();
    let builder = || sh_in("/tmp").bind(tree.path(), "/work");
    // What a mount covers is not in the sandbox, and what it brings is. The
    // file a bind has the launch create is there too.
    assert_eq!(
        hides_of(
            builder()
                .bind(over.path(), "/work/app/deep")
                .bind(over.join("other.pem"), "/work/config/late.pem")
                .hide_matching("/work", ["*.pem"])
        ),
        ["work/app/deep/other.pem", "work/config/late.pem"],
    );
    assert_eq!(
        hides_of(
            builder()
                .hide_matching("/work", ["*.pem"])
                .bind(over.path(), "/work/app/deep")
        ),
        ["work/app/deep/key.pem"],
    );
    // A directory hidden first is not looked into, and an entry already hidden,
    // by its path or another pattern, is not hidden again.
    assert_eq!(
        hides_of(
            builder()
                .hide("/work/app")
                .hide("/work/.env")
                .hide_matching("/work", [".env*"])
                .hide_matching("/work", [".env"])
        ),
        ["work/app", "work/.env", "work/.environment"],
    );
}

#[test]
fn a_hide_by_pattern_of_a_directory_that_is_missing_hides_nothing() {
    let tree = tree_of_names("matching-missing");
    let builder = || sh_in("/tmp").bind(tree.path(), "/work");
    let none: [&str; 0] = [];
    assert_eq!(
        hides_of(builder().hide_matching("/work/absent", ["*"])),
        none
    );
    // A tmpfs of the sandbox's own holds nothing yet.
    assert_eq!(hides_of(builder().hide_matching("/tmp", ["*"])), none);
    // Through a link, the entries are where it leads.
    assert_eq!(
        hides_of(builder().hide_matching("/work/app/config", ["val*"])),
        ["work/config/values"],
    );
    let err = refused(builder().hide_matching("/work/env", ["*"]));
    assert!(
        matches!(&err, ConfigError::HideMatchingUnread { directory, .. }
            if directory == Path::new("/work/env")),
        "{err:?}"
    );
}

#[test]
fn a_pattern_that_names_no_entry_is_refused() {
    let builder = || sh_in("/tmp");
    for (names, says) in [
        (&[][..], "no name is given"),
        (&[".env", ""], "\"\" is no pattern"),
        (&["config/.env"], "\"config/.env\" is no pattern"),
        (&[".."], "\"..\" is no pattern"),
        (&["a\0"], "\"a\\0\" is no pattern"),
        (
            &[".env", r"*[\-_]key"],
            r#""*[\\-_]key" holds a \ inside [...]"#,
        ),
        (&[r"[!a\]]"], "read differently"),
    ] {
        let err = refused(builder().hide_matching("/work", names.iter().copied()));
        assert!(
            matches!(err, ConfigError::HideMatchingInvalid { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains(says), "{err}");
    }
    // One outside a set, or in what a missing bracket leaves no set, is read one
    // way.
    for name in [r"\*key", r"key\[", r"[key\-", "*[_-]key"] {
        let built = builder().hide_matching("/work", [name]).build();
        assert!(built.is_ok(), "{name}: {built:?}");
    }
}

/// A directory the build cannot read may hold a name to hide, so it is refused,
/// and hiding it first leaves it out.
#[test]
fn a_directory_the_build_cannot_read_is_refused_by_a_hide_by_pattern() {
    use std::os::unix::fs::PermissionsExt;

    if !ferroday_cage_testkit::require::not_root("a mode keeps nothing from root") {
        return;
    }
    let tree = tree_of_names("matching-unread");
    let closed = tree.join("config");
    let builder = || sh_in("/tmp").bind(tree.path(), "/work");
    // The caller owns it, so the command could give itself the mode. One that
    // can be searched and not listed holds names that can be guessed.
    for mode in [0o000, 0o300, 0o600] {
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode)).unwrap();
        let read = refused(builder().hide_matching("/work", ["values"]));
        let hidden = builder()
            .hide("/work/config")
            .hide_matching("/work", ["values"])
            .build();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(&read, ConfigError::HideMatchingUnread { directory, .. }
                if directory == Path::new("/work/config")),
            "{mode:o}: {read:?}"
        );
        hidden.expect("a hidden directory is not looked into");
    }
}

/// The matches count among the mounts a sandbox takes.
#[test]
fn a_hide_by_pattern_takes_at_most_the_bound_of_mounts() {
    let tree = Scratch::new("matching-bound");
    for at in 0..MAX_MOUNTS {
        std::fs::write(tree.join(at.to_string()), b"").unwrap();
    }
    let err = refused(
        sh_in("/tmp")
            .bind(tree.path(), "/work")
            .hide_matching("/work", ["*"]),
    );
    assert!(
        matches!(err, ConfigError::HideMatchingTooMany { max, .. } if max == MAX_MOUNTS),
        "{err:?}"
    );
}

/// Each hide among `ops`, its target and whether the launch requires it found.
fn required_hides(ops: &[mechanism::MountOp]) -> Vec<(String, bool)> {
    ops.iter()
        .filter_map(|op| match &op.action {
            MountAction::Hide { target, required } => {
                Some((target.to_string_lossy().into_owned(), *required))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn the_default_plan_isolates_pids_and_mounts_a_fresh_proc() {
    let cage = sh_in("/tmp").build().unwrap();
    assert!(cage.plan.pid_namespace);
    assert!(cage.plan.unshare.contains(UnshareFlags::NEWPID));
    assert!(matches!(cage.plan.stdin, StdioPlan::Inherit));
    assert!(!cage.plan.stop_with_caller);
    let proc_op = &cage.plan.ops[cage
        .plan
        .op_labels
        .iter()
        .position(|label| label == "/proc")
        .unwrap()];
    assert!(matches!(proc_op.action, MountAction::Procfs { .. }));
}

#[test]
fn without_a_pid_namespace_proc_is_a_bind_of_the_host_procfs() {
    let cage = sh_in("/tmp").pid_namespace(false).build().unwrap();
    assert!(!cage.plan.pid_namespace);
    assert!(!cage.plan.unshare.contains(UnshareFlags::NEWPID));
    let proc_op = &cage.plan.ops[cage
        .plan
        .op_labels
        .iter()
        .position(|label| label == "/proc")
        .unwrap()];
    assert!(matches!(proc_op.action, MountAction::Bind { .. }));
}

#[test]
fn stdin_and_lifetime_options_reach_the_plan() {
    let cage = sh_in("/tmp")
        .stdin(Stdio::Null)
        .stop_with_caller(true)
        .build()
        .unwrap();
    assert!(matches!(cage.plan.stdin, StdioPlan::Null));
    assert!(cage.plan.stop_with_caller);
}

#[test]
fn a_started_sandbox_is_tied_to_its_handles_unless_stated_otherwise() {
    let unstated = sh_in("/tmp").build().unwrap();
    assert!(!unstated.plan.stop_with_caller, "a command runs untied");
    assert!(unstated.started().unwrap().stop_with_caller);
    for tie in [false, true] {
        let stated = sh_in("/tmp").stop_with_caller(tie).build().unwrap();
        assert_eq!(stated.started().unwrap().stop_with_caller, tie);
    }
}

#[test]
fn each_stream_lowers_into_its_own_plan_field() {
    // Three independent dispositions, so a sandbox that discards its
    // standard error keeps whatever the other two were set to.
    let cage = sh_in("/tmp")
        .stdin(Stdio::from_fd(open_null()))
        .stderr(Stdio::Null)
        .build()
        .unwrap();
    assert!(matches!(cage.plan.stdin, StdioPlan::Fd(_)));
    assert!(matches!(cage.plan.stdout, StdioPlan::Inherit));
    assert!(matches!(cage.plan.stderr, StdioPlan::Null));
}

#[test]
fn the_session_follows_standard_input_alone() {
    // The output pair is closed by its own disposition, not by the session,
    // so directing it elsewhere must not start one: a command that still
    // inherits standard input is still in the caller's session, where its
    // job control lives.
    let cage = sh_in("/tmp")
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .build()
        .unwrap();
    assert!(!cage.plan.own_session);

    let cage = sh_in("/tmp").stdin(Stdio::Null).build().unwrap();
    assert!(cage.plan.own_session);
}

#[test]
fn a_raw_mount_lowers_with_its_flags_in_declaration_order() {
    // Declared before the bind, so it is applied before the bind. The two
    // kinds share one sequence precisely so this is expressible.
    let cage = sh_in("/tmp")
        .raw_mount(
            RawMount::new("/raw")
                .source("none")
                .fstype("tmpfs")
                .flags(0x6) // MS_NOSUID | MS_NODEV
                .data("mode=0777"),
        )
        .bind("/etc", "/host-etc")
        .build()
        .unwrap();
    let raw_index = cage
        .plan
        .op_labels
        .iter()
        .position(|label| label == "raw mount at \"/raw\"")
        .unwrap();
    let bind_index = cage
        .plan
        .op_labels
        .iter()
        .position(|label| label.contains("/host-etc"))
        .unwrap();
    assert!(
        raw_index < bind_index,
        "the declared order is the applied order"
    );
    match &cage.plan.ops[raw_index].action {
        MountAction::Raw {
            source,
            fstype,
            flags,
            data,
            ..
        } => {
            assert_eq!(source.to_str().unwrap(), "none");
            assert_eq!(fstype.to_str().unwrap(), "tmpfs");
            assert_eq!(flags.bits(), 0x6);
            assert_eq!(data.to_str().unwrap(), "mode=0777");
        }
        other => panic!("expected a raw mount action, got {other:?}"),
    }
}

#[test]
fn a_raw_mount_target_is_validated_like_a_bind_target() {
    let err = sh_in("/tmp")
        .raw_mount(RawMount::new("relative"))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::MountTargetInvalid { .. })
    ));
}

#[test]
fn raw_mount_flags_beyond_the_kernel_word_are_rejected() {
    let err = sh_in("/tmp")
        .raw_mount(RawMount::new("/raw").flags(1 << 40))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::MountFlagsInvalid { target, flags }) => {
            assert_eq!(flags, 1 << 40);
            assert_eq!(target, Path::new("/raw"), "the raw mount is named");
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn a_nul_byte_in_raw_mount_data_is_rejected() {
    let err = sh_in("/tmp")
        .raw_mount(RawMount::new("/raw").fstype("tmpfs").data("mode\u{0}777"))
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::EmbeddedNul { value }) => {
            assert_eq!(value, OsStr::new("mode\u{0}777"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn toggles_remove_the_profile_mounts() {
    // Each toggle removes its own mount; the procfs the nested user
    // namespace's map is established through comes back as the caller's
    // own, which is what `mount_proc(false)` now obliges them to supply.
    let cage = sh_in("/tmp")
        .mount_proc(false)
        .mount_dev(false)
        .mount_tmp(false)
        .bind("/proc", "/proc")
        .build()
        .unwrap();
    assert_eq!(cage.plan.op_labels.len(), 1, "{:?}", cage.plan.op_labels);
    assert!(cage.plan.op_labels[0].starts_with("\"/proc\" at \"/proc\""));
}

#[test]
fn a_container_with_no_procfs_at_all_is_refused() {
    // The nested user namespace that locks the sandbox's mount flags
    // establishes its identity map through a procfs, by path, from inside
    // the sandbox. A profile that mounts none is refused here rather than
    // failing at launch on a path nobody asked for.
    let err = sh_in("/tmp").mount_proc(false).build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::NestedUsernsNeedsProcfs),
    ));
}

#[test]
fn a_covered_procfs_does_not_hide_one_that_is_still_standing() {
    // The ops run in order, so a later mount can bury an earlier one, and
    // the scan follows the same order. What it must not do is track only
    // the most recent candidate: this profile mounts a procfs, mounts a
    // second, and covers the second — and the first is still there to
    // establish the map through.
    let cage = sh_in("/tmp")
        .mount_proc(false)
        .raw_mount(RawMount::new("/proc").fstype("proc"))
        .raw_mount(RawMount::new("/mnt").fstype("proc"))
        .raw_mount(RawMount::new("/mnt").fstype("tmpfs"))
        .build()
        .expect("the first procfs is still visible");
    let nested = cage.plan.nested.as_ref().expect("a container nests");
    let crate::mechanism::NestedMap::SelfWritten { procfs } = &nested.map else {
        panic!("this tier writes its own map: {:?}", nested.map);
    };
    // The procfs that is still standing, not the one the tmpfs came to
    // rest on.
    assert_eq!(procfs.to_bytes(), b"/proc");
}

#[test]
fn an_op_that_mounts_nothing_does_not_hide_a_procfs() {
    // A remount and a propagation change act on the mount already standing
    // at their target; neither brings a mount to rest over it. Each kept
    // the managed procfs standing, and writable, so the profile is valid.
    const MS_REMOUNT: u64 = 0x20;
    const MS_PRIVATE: u64 = 1 << 18;
    const MS_NOEXEC: u64 = 8;
    for flags in [
        MS_REMOUNT | MS_NOEXEC,
        MS_REMOUNT | u64::from(MountFlags::BIND.bits()) | MS_NOEXEC,
        MS_PRIVATE,
    ] {
        sh_in("/tmp")
            .raw_mount(RawMount::new("/proc").flags(flags))
            .build()
            .unwrap_or_else(|err| panic!("flags {flags:#x}: {err}"));
    }

    // A move does bring a mount to rest: whatever stood at its source now
    // covers the managed procfs, which is gone from the sandbox's view.
    const MS_MOVE: u64 = 0x2000;
    let err = sh_in("/tmp")
        .raw_mount(RawMount::new("/proc").source("/mnt").flags(MS_MOVE))
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::NestedUsernsNeedsProcfs)),
        "{err}"
    );
}

/// The nested map is written through the procfs, so one that is standing
/// but cannot take the write is refused at build, as an absent one is,
/// rather than failing the launch with `EROFS` or `ENOENT`. Where read-only
/// is the one reason it does not count, the refusal says so.
#[test]
fn a_procfs_the_nested_map_cannot_be_written_through_is_refused() {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 0x20;
    const MS_BIND: u64 = 0x1000;
    let refused = |builder: CageBuilder, what: &str| {
        let err = builder.build().unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::NestedUsernsNeedsProcfs)),
            "{what}: {err}",
        );
    };
    let read_only = |builder: CageBuilder, what: &str| {
        let err = builder.build().unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Config(ConfigError::NestedUsernsProcfsReadOnly { target })
                    if target == Path::new("/proc")
            ),
            "{what}: {err}",
        );
    };
    let opted_out = || sh_in("/tmp").managed_mounts(false);

    read_only(opted_out().bind_ro("/proc", "/proc"), "a read-only bind");
    read_only(
        sh_in("/tmp")
            .mount_proc(false)
            .raw_mount(RawMount::new("/proc").fstype("proc").flags(MS_RDONLY)),
        "a read-only raw procfs",
    );
    for remount in [MS_REMOUNT | MS_RDONLY, MS_REMOUNT | MS_BIND | MS_RDONLY] {
        read_only(
            sh_in("/tmp").raw_mount(RawMount::new("/proc").flags(remount)),
            "a read-only remount",
        );
    }
    // A path made read-only at the procfs leaves it where it stood,
    // read-only, and so does one above it.
    read_only(sh_in("/tmp").read_only("/proc"), "a read-only /proc");
    let err = sh_in("/tmp")
        .mount_proc(false)
        .raw_mount(RawMount::new("/sys/proc").fstype("proc"))
        .read_only("/sys")
        .build()
        .unwrap_err();
    assert!(
        matches!(
            &err,
            Error::Config(ConfigError::NestedUsernsProcfsReadOnly { target })
                if target == Path::new("/sys/proc")
        ),
        "a read-only path above the procfs: {err}",
    );
    // A read-only procfs a later mount covers is gone, not read-only.
    refused(
        opted_out()
            .bind_ro("/proc", "/proc")
            .raw_mount(RawMount::new("/proc").fstype("tmpfs")),
        "a covered read-only bind",
    );
    // Not the root of a procfs, though each carries its magic number: the
    // map files are named under `self`, which neither holds.
    refused(
        opted_out().bind("/proc/sys", "/proc"),
        "a bind of /proc/sys",
    );
    refused(
        opted_out().bind("/proc/self", "/proc"),
        "a bind of /proc/self",
    );

    // The last remount decides, and one that makes it writable again
    // leaves a procfs the map can be written through.
    sh_in("/tmp")
        .raw_mount(RawMount::new("/proc").flags(MS_REMOUNT | MS_RDONLY))
        .raw_mount(RawMount::new("/proc").flags(MS_REMOUNT))
        .build()
        .expect("a procfs remounted writable serves");
    // A read-only remount elsewhere leaves this one as it was, and so does
    // a path made read-only within the procfs.
    sh_in("/tmp")
        .raw_mount(RawMount::new("/tmp").flags(MS_REMOUNT | MS_RDONLY))
        .build()
        .expect("a remount of another mount leaves the procfs writable");
    sh_in("/tmp")
        .read_only("/proc/sys")
        .build()
        .expect("a read-only tree within the procfs leaves its root writable");
    opted_out()
        .bind("/proc", "/proc")
        .build()
        .expect("a writable bind of a procfs root serves");
}

/// `mount(2)` discards the legacy magic number from the high half of its
/// flags before it reads them, and the magic's bits overlap `MS_PRIVATE`
/// and `MS_SLAVE`. A raw mount carrying it is the fresh mount the kernel
/// performs, not a propagation change.
#[test]
fn a_raw_mount_carrying_the_legacy_magic_is_read_as_the_kernel_reads_it() {
    const MS_MGC_VAL: u32 = 0xC0ED_0000;
    let magic = |flags: u32| Arrival::of_raw(MountFlags::from_bits_retain(MS_MGC_VAL | flags));
    assert_eq!(magic(0), Some(Arrival::Fresh));
    assert_eq!(magic(MountFlags::BIND.bits()), Some(Arrival::Tree));
    assert_eq!(magic(0x20), None, "a remount");

    sh_in("/tmp")
        .mount_proc(false)
        .raw_mount(
            RawMount::new("/proc")
                .fstype("proc")
                .flags(u64::from(MS_MGC_VAL)),
        )
        .build()
        .expect("a raw procfs carrying the magic is a procfs");
    // Discarding the magic leaves the low half, `MS_RDONLY` included, as
    // the caller gave it.
    let err = sh_in("/tmp")
        .mount_proc(false)
        .raw_mount(
            RawMount::new("/proc")
                .fstype("proc")
                .flags(u64::from(MS_MGC_VAL) | 1),
        )
        .build()
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::NestedUsernsProcfsReadOnly { .. })
        ),
        "{err}",
    );
}

#[test]
fn a_moved_mount_is_held_to_the_bind_rule() {
    // `mount(2)` ignores the filesystem type of a move as it does of a bind,
    // so a move naming `proc` is a fresh procfs only if its source is one,
    // and then not a fresh one.
    const MS_MOVE: u64 = 0x2000;
    let moved = |source: &str| {
        sh_in("/tmp")
            .mount_proc(false)
            .raw_mount(
                RawMount::new("/proc")
                    .source(source)
                    .fstype("proc")
                    .flags(MS_MOVE),
            )
            .build()
    };
    assert!(matches!(
        moved("/tmp").unwrap_err(),
        Error::Config(ConfigError::NestedUsernsNeedsProcfs),
    ));
    // The host's procfs, moved, serves the single map, whose command
    // reaches its own map files through `self`.
    moved("/proc").expect("a moved procfs serves the single-identity map");
}

#[test]
fn a_raw_mount_that_binds_is_a_bind_whatever_it_calls_its_filesystem() {
    // `mount(2)` ignores `fstype` when `MS_BIND` is set, so a raw op
    // carrying that flag mounts whatever its source already is. Reading it
    // by the name it gives would have this configuration satisfy the
    // fresh-procfs requirement it does not meet, and the failure would
    // arrive at launch rather than here.
    let err = sh_in("/tmp")
        .mount_proc(false)
        .identity_map(IdentityMap::ranges(
            vec![crate::IdRange {
                inside: 0,
                outside: 1000,
                count: 1,
            }],
            vec![crate::IdRange {
                inside: 0,
                outside: 1000,
                count: 1,
            }],
        ))
        .id_mapper(Scripted::requested())
        .raw_mount(
            RawMount::new("/proc")
                .source("/proc")
                .fstype("proc")
                .flags(MountFlags::BIND.bits().into()),
        )
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::NestedUsernsNeedsProcfs)),
        "{err:?}",
    );
}

#[test]
fn a_delegated_map_outside_a_pid_namespace_needs_no_procfs() {
    // The requirement follows the route the map actually takes. A range map
    // without a PID namespace is written by the launch stage, outside the
    // sandbox, through the host's own `/proc` — opened before the pivot,
    // and never named through the profile — so a profile that mounts no
    // procfs serves it. Refusing this configuration would rule out
    // `managed_mounts(false)`, the reproducibility opt-out, alongside a
    // range map for no reason the code has.
    let cage = sh_in("/tmp")
        .mount_proc(false)
        .pid_namespace(false)
        .identity_map(IdentityMap::ranges(
            vec![crate::IdRange {
                inside: 0,
                outside: 1000,
                count: 1,
            }],
            vec![crate::IdRange {
                inside: 0,
                outside: 1000,
                count: 1,
            }],
        ))
        .id_mapper(Scripted::requested())
        .build()
        .expect("no procfs is needed where no in-sandbox delegate reads one");
    let nested = cage.plan.nested.as_ref().expect("a container nests");
    assert!(matches!(
        nested.map,
        crate::mechanism::NestedMap::Delegated { procfs_op: None },
    ));
}

#[test]
fn a_ranged_map_in_a_pid_namespace_will_not_take_a_bound_procfs() {
    // The sandbox's own delegate names the command's map files by the pid
    // its `fork` returned, which is a pid of the sandbox's PID namespace. A
    // bind of the host's procfs does not index that namespace, so it cannot
    // serve — while the same bind serves the single-identity tier, whose
    // command reaches its own map through `self`.
    let ranged = || {
        sh_in("/tmp")
            .managed_mounts(false)
            .bind("/proc", "/proc")
            .identity_map(IdentityMap::ranges(
                vec![crate::IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1,
                }],
                vec![crate::IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1,
                }],
            ))
            .id_mapper(Scripted::requested())
    };
    assert!(matches!(
        ranged().build().unwrap_err(),
        Error::Config(ConfigError::NestedUsernsNeedsProcfs),
    ));
    // Without a PID namespace of its own the sandbox's pids are the
    // caller's, and the bind indexes exactly the processes the delegate
    // names.
    ranged()
        .pid_namespace(false)
        .build()
        .expect("a bound procfs serves where the pids agree");
}

#[test]
fn denied_network_isolates_but_leaves_loopback_down() {
    let cage = sh_in("/tmp").network(Network::None).build().unwrap();
    assert!(cage.plan.unshare.contains(UnshareFlags::NEWNET));
    assert!(!cage.plan.configure_loopback);
    assert!(
        !cage
            .plan
            .op_labels
            .contains(&"/etc/resolv.conf".to_string())
    );
}

fn subordinate_cage() -> CageBuilder {
    sh_in("/tmp")
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(Scripted::resolving(allocation()))
}

#[test]
fn the_default_identity_plan_is_the_single_map() {
    let cage = sh_in("/tmp").build().unwrap();
    assert!(matches!(cage.plan.identity, IdentityPlan::Single));
    assert!(cage.plan.run_as.is_none());
}

#[test]
fn a_delegate_resolved_map_reaches_the_plan() {
    let cage = subordinate_cage().build().unwrap();
    match &cage.plan.identity {
        IdentityPlan::Ranged { map, .. } => {
            assert_eq!(map.uid().len(), 2);
            assert_eq!(map.uid()[0].outside, 1000);
            assert_eq!(map.gid()[1].count, 65536);
        }
        other => panic!("expected a ranged identity plan, got {other:?}"),
    }
}

#[test]
fn an_invalid_range_request_is_rejected_before_any_delegate() {
    let delegate = Scripted::requested();
    let err = sh_in("/tmp")
        .identity_map(IdentityMap::ranges(vec![], vec![]))
        .id_mapper(delegate.clone())
        .build()
        .unwrap_err();
    assert_eq!(delegate.asked(), []);
    assert!(matches!(
        err,
        Error::Config(ConfigError::IdentityMapInvalid { .. })
    ));
}

#[test]
fn an_unsatisfiable_range_request_is_a_config_error() {
    // Without a configured delegate, the bundled chain must refuse: the
    // direct mapper requires capabilities an unprivileged test run does
    // not hold.
    if crate::idmap::effective_capabilities().contains(rustix::thread::CapabilitySet::SETUID) {
        ferroday_cage_testkit::require::premise_unmet(
            "a caller holding CAP_SETUID maps any range directly, so nothing refuses it",
        );
        return;
    }
    let extent = crate::IdRange {
        inside: 0,
        outside: 4_000_000_000,
        count: 1,
    };
    let request = IdentityMap::ranges(vec![extent], vec![extent]);
    let err = sh_in("/tmp").identity_map(request).build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::IdentityMapUnavailable { .. })
    ));
}

#[test]
fn a_configured_delegates_refusal_is_carried_as_the_source() {
    /// Refuses as a helper that could not be run, with the OS error as the
    /// refusal's source, which a scripted delegate's refusal does not carry.
    #[derive(Debug)]
    struct Refusing;
    impl crate::IdMapper for Refusing {
        fn resolve(&self, _request: &IdentityMap) -> Result<crate::ResolvedMap, crate::IdMapError> {
            Err(crate::IdMapError::helper_spawn(
                "newuidmap",
                Some(std::io::Error::from_raw_os_error(
                    Errno::ACCESS.raw_os_error(),
                )),
            ))
        }
        fn apply(&self, _pid: u32, _map: &crate::ResolvedMap) -> Result<(), crate::IdMapError> {
            Ok(())
        }
    }
    let err = sh_in("/tmp")
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(Refusing)
        .build()
        .unwrap_err();
    let Error::Config(config) = &err else {
        panic!("unexpected error: {err}");
    };
    // The delegate's error is the source, and its own source, the OS
    // error, is reachable through it rather than flattened into text.
    let delegate = std::error::Error::source(config).expect("the delegate's refusal");
    assert!(
        matches!(
            delegate.downcast_ref::<crate::IdMapError>(),
            Some(crate::IdMapError::HelperSpawn { .. })
        ),
        "{delegate}"
    );
    let os = delegate.source().expect("the helper's OS error");
    assert_eq!(
        os.downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(Errno::ACCESS.raw_os_error()),
    );
}

#[test]
fn run_as_requires_a_mapped_uid() {
    let err = subordinate_cage()
        .run_as(Identity::new(70000, 0))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsUnmapped {
            id: 70000,
            space: "uid"
        })
    ));
}

#[test]
fn run_as_requires_a_mapped_gid_and_groups() {
    let err = subordinate_cage()
        .run_as(Identity::new(250, 70000))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsUnmapped {
            id: 70000,
            space: "gid"
        })
    ));

    let err = subordinate_cage()
        .run_as(Identity::new(250, 250).groups([250, 70000]))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsUnmapped {
            id: 70000,
            space: "supplementary group"
        })
    ));
}

#[test]
fn a_mapped_run_as_freezes_into_the_plan() {
    let cage = subordinate_cage()
        .run_as(Identity::new(250, 250).groups([250, 100]))
        .build()
        .unwrap();
    let run_as = cage.plan.run_as.as_ref().unwrap();
    assert_eq!(run_as.uid.as_raw(), 250);
    assert_eq!(run_as.gid.as_raw(), 250);
    let groups: Vec<u32> = run_as
        .groups
        .iter()
        .flatten()
        .map(|group| group.as_raw())
        .collect();
    assert_eq!(groups, [250, 100]);
}

/// A range map whose gid list is the caller's own gid alone has the
/// single-identity map's gid map, which the shadow helpers establish by
/// denying `setgroups`. A run-as identity under it is valid and keeps the
/// group list it inherited, where a `setgroups` call would fail the launch;
/// a group list of its own is refused here, as under the single map.
#[test]
fn an_own_gid_alone_gid_map_sets_no_group_list() {
    let own = |id: u32| {
        vec![crate::IdRange {
            inside: 0,
            outside: id,
            count: 1,
        }]
    };
    let euid = rustix::process::geteuid().as_raw();
    let egid = rustix::process::getegid().as_raw();
    let mut uid = own(euid);
    uid.push(crate::IdRange {
        inside: 1,
        outside: 100_000,
        count: 65_536,
    });
    let own_gid = || {
        sh_in("/tmp")
            .identity_map(IdentityMap::ranges(uid.clone(), own(egid)))
            .id_mapper(Scripted::requested())
    };

    let cage = own_gid()
        .run_as(Identity::new(250, 0))
        .build()
        .expect("a non-root uid under the caller's own gid builds");
    let run_as = cage.plan.run_as.as_ref().unwrap();
    assert_eq!(run_as.uid.as_raw(), 250);
    assert!(run_as.groups.is_none(), "{:?}", run_as.groups);

    let err = own_gid()
        .run_as(Identity::new(250, 0).groups([0]))
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::RunAsGroupsWithSingleMap)),
        "{err}",
    );

    // A single gid that is not the caller's own is a map a helper wrote
    // from a subordinate grant, and the list is set as given.
    let cage = sh_in("/tmp")
        .identity_map(IdentityMap::ranges(uid.clone(), own(100_000)))
        .id_mapper(Scripted::requested())
        .run_as(Identity::new(250, 0))
        .build()
        .expect("a subordinate gid builds");
    assert_eq!(cage.plan.run_as.as_ref().unwrap().groups, Some(Vec::new()));
}

#[test]
fn run_as_root_is_valid_under_the_single_map() {
    let cage = sh_in("/tmp").run_as(Identity::new(0, 0)).build().unwrap();
    let run_as = cage.plan.run_as.as_ref().unwrap();
    assert_eq!(run_as.uid.as_raw(), 0);
}

#[test]
fn run_as_nonroot_under_the_single_map_is_outside_it() {
    let err = sh_in("/tmp")
        .run_as(Identity::new(250, 250).groups([250]))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsOutsideSingleMap {
            id: 250,
            space: "uid",
            presented: 0,
        })
    ));
    // The message names the remedy, since the map has no other id to
    // switch to.
    let Error::Config(config) = &err else {
        unreachable!("matched above")
    };
    assert!(
        config.to_string().contains("present the caller as uid 250"),
        "{config}"
    );
}

/// The single-identity map's nested map gives the sandbox's root the
/// inside id the command sees: 0 by default.
#[test]
fn the_single_maps_nested_map_presents_root_by_default() {
    let cage = sh_in("/tmp").build().unwrap();
    let nested = cage.plan.nested.as_ref().unwrap();
    assert_eq!(nested.uid_lines, b"0 0 1\n");
    assert_eq!(nested.gid_lines, b"0 0 1\n");
    assert!(cage.plan.present_as.is_none());
}

#[test]
fn a_presented_identity_is_the_nested_maps_inside_id() {
    let cage = sh_in("/tmp")
        .present_as(PresentedIdentity::Ids {
            uid: 1000,
            gid: 100,
        })
        .build()
        .unwrap();
    let nested = cage.plan.nested.as_ref().unwrap();
    assert!(matches!(nested.map, NestedMap::SelfWritten { .. }));
    assert_eq!(nested.uid_lines, b"1000 0 1\n");
    assert_eq!(nested.gid_lines, b"100 0 1\n");
    // The sandbox's own map is untouched: it is still built as root.
    assert!(matches!(cage.plan.identity, IdentityPlan::Single));
    assert!(cage.plan.run_as.is_none());
    let presented = cage.plan.present_as.unwrap();
    assert_eq!((presented.uid, presented.gid), (1000, 100));
}

#[test]
fn own_presents_the_callers_effective_ids() {
    let cage = sh_in("/tmp")
        .present_as(PresentedIdentity::Own)
        .build()
        .unwrap();
    let presented = cage.plan.present_as.unwrap();
    assert_eq!(
        (presented.uid, presented.gid),
        (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        ),
    );
}

/// Under a presented identity the map's one id is that identity, so a
/// run-as identity may name it, which switches nothing, and nothing else.
#[test]
fn run_as_under_a_presented_identity_names_that_identity_or_nothing() {
    let presented = || {
        sh_in("/tmp").present_as(PresentedIdentity::Ids {
            uid: 1000,
            gid: 1000,
        })
    };
    let same = presented()
        .run_as(Identity::new(1000, 1000))
        .build()
        .unwrap();
    assert_eq!(same.plan.run_as.as_ref().unwrap().uid.as_raw(), 1000);

    let err = presented().run_as(Identity::new(0, 0)).build().unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsOutsideSingleMap {
            id: 0,
            space: "uid",
            presented: 1000,
        })
    ));
    let err = presented()
        .run_as(Identity::new(1000, 0))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsOutsideSingleMap {
            id: 0,
            space: "gid",
            presented: 1000,
        })
    ));
    let err = presented()
        .run_as(Identity::new(1000, 1000).groups([1000]))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsGroupsWithSingleMap)
    ));
}

/// A range map has ids of its own to run as, and refuses a presented
/// identity before its delegate is consulted.
#[test]
fn a_range_map_refuses_a_presented_identity() {
    let err = subordinate_cage()
        .present_as(PresentedIdentity::Own)
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::PresentAsWithRangeMap)
    ));
}

/// The kernel refuses the id `(u32)-1` in any map, so a presented identity
/// naming it is a configuration error rather than a launch failure.
#[test]
fn a_presented_identity_of_the_sentinel_id_is_refused() {
    for (uid, gid) in [(u32::MAX, 1000), (1000, u32::MAX)] {
        let err = sh_in("/tmp")
            .present_as(PresentedIdentity::Ids { uid, gid })
            .build()
            .unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::IdentityMapInvalid { .. })),
            "{err}"
        );
    }
}

/// A presented uid of 0 would make the nested map `0 0 1`, and the command
/// root inside with every capability, so it is refused at build. A gid of 0
/// carries no capability, and is presented.
#[test]
fn a_presented_identity_of_uid_0_is_refused() {
    for gid in [0, 100] {
        let presented = PresentedIdentity::ids(0, gid);
        let err = sh_in("/tmp").present_as(presented).build().unwrap_err();
        let Error::Config(err @ ConfigError::PresentAsRoot { identity }) = &err else {
            panic!("expected the refusal, got {err:?}");
        };
        assert_eq!(*identity, presented);
        assert!(err.to_string().contains("has uid 0"), "{err}");
    }
    let cage = sh_in("/tmp")
        .present_as(PresentedIdentity::ids(1000, 0))
        .build()
        .expect("a presented gid of 0 is accepted");
    let presented = cage.plan.present_as.unwrap();
    assert_eq!((presented.uid, presented.gid), (1000, 0));
}

/// `own` is the caller's own uid, which is 0 for the host's root, and is
/// refused there as a uid of 0 given outright is.
#[test]
fn own_resolving_to_uid_0_is_refused() {
    let err = present_plan(PresentedIdentity::Own, 0, 0).unwrap_err();
    let Error::Config(
        err @ ConfigError::PresentAsRoot {
            identity: PresentedIdentity::Own,
        },
    ) = &err
    else {
        panic!("expected the refusal, got {err:?}");
    };
    assert!(
        err.to_string().contains("`own` is the caller's uid, 0"),
        "{err}"
    );
    assert!(present_plan(PresentedIdentity::Own, 1000, 0).is_ok());

    // And through the build, against whoever runs the test.
    let built = sh_in("/tmp").present_as(PresentedIdentity::Own).build();
    if rustix::process::geteuid().is_root() {
        assert!(matches!(
            built,
            Err(Error::Config(ConfigError::PresentAsRoot { .. }))
        ));
    } else {
        built.expect("a non-root caller presents as itself");
    }
}

#[test]
fn run_as_groups_under_the_single_map_are_rejected() {
    // Group 0 is mapped, but establishing the single-identity map denies
    // setgroups, so no group list can ever be applied inside it.
    let err = sh_in("/tmp")
        .run_as(Identity::new(0, 0).groups([0]))
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::RunAsGroupsWithSingleMap)
    ));
}

#[cfg(feature = "hardening")]
#[test]
fn a_kept_setid_capability_with_nonroot_run_as_is_rejected() {
    use crate::hardening::Capability;
    let err = subordinate_cage()
        .run_as(Identity::new(250, 250))
        .keep_capabilities([Capability::NetBindService, Capability::Setuid])
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::SetidCapWithNonRootIdentity {
            capability: "CAP_SETUID"
        })
    ));
}

#[cfg(feature = "hardening")]
#[test]
fn nonroot_run_as_with_kept_caps_sets_the_securebits() {
    use crate::hardening::Capability;
    let cage = subordinate_cage()
        .run_as(Identity::new(250, 250))
        .keep_capabilities([Capability::NetBindService])
        .build()
        .unwrap();
    assert!(cage.plan.hardening.set_securebits);
    // drop_all is an explicitly empty keep set: its post-switch
    // bounding-set narrowing needs the securebits too.
    let cage = subordinate_cage()
        .run_as(Identity::new(250, 250))
        .drop_all_capabilities()
        .build()
        .unwrap();
    assert!(cage.plan.hardening.set_securebits);
}

#[cfg(feature = "hardening")]
#[test]
fn the_securebits_stay_clear_without_run_as_or_without_kept_caps() {
    use crate::hardening::Capability;
    // Kept capabilities under the root identity: no switch, no bits.
    let cage = sh_in("/tmp")
        .keep_capabilities([Capability::NetBindService])
        .build()
        .unwrap();
    assert!(!cage.plan.hardening.set_securebits);
    // A non-root identity without a keep request: the kernel clearing
    // the capabilities across the switch is the correct outcome.
    let cage = subordinate_cage()
        .run_as(Identity::new(250, 250))
        .build()
        .unwrap();
    assert!(!cage.plan.hardening.set_securebits);
}

/// A presented identity is never root inside, so there is no switch for the
/// securebits to carry capabilities across, and no mapped uid 0 for a kept
/// set-id capability to return to. A run-as identity naming it switches
/// nothing either.
#[cfg(feature = "hardening")]
#[test]
fn a_presented_identity_keeps_capabilities_without_a_switch() {
    use crate::hardening::Capability;
    for run_as in [None, Some(Identity::new(1000, 1000))] {
        let builder = sh_in("/tmp")
            .present_as(PresentedIdentity::Ids {
                uid: 1000,
                gid: 1000,
            })
            .keep_capabilities([Capability::NetBindService, Capability::Setuid]);
        let builder = match run_as {
            Some(identity) => builder.run_as(identity),
            None => builder,
        };
        let cage = builder.build().unwrap();
        assert!(!cage.plan.hardening.set_securebits);
    }
}

/// Whether the plan holds the managed `resolv.conf` bind.
fn binds_resolv_conf(cage: &Cage) -> bool {
    cage.plan
        .op_labels
        .contains(&"/etc/resolv.conf".to_string())
}

/// `path` expressed relative to the process's working directory, for a
/// test that needs a root the caller named relatively. Both are absolute
/// and physical — `current_dir` reports the kernel's own answer — so
/// ascending to the root and descending again names the same directory.
fn relative_to_working_dir(path: &Path) -> PathBuf {
    let working = std::env::current_dir().expect("a working directory");
    let mut relative = PathBuf::new();
    for _ in working.components().skip(1) {
        relative.push("..");
    }
    relative.extend(path.components().skip(1));
    relative
}

/// Whether the host end of the `resolv.conf` bind is available at all; the
/// rootfs end is what each case below varies.
fn host_has_resolv_conf() -> bool {
    std::fs::canonicalize("/etc/resolv.conf")
        .map(|path| path.is_file())
        .unwrap_or(false)
}

/// Whether the host has a resolver configuration a test can watch the
/// build bind; the skip without one says so.
fn resolv_conf_to_bind() -> bool {
    let present = host_has_resolv_conf();
    if !present {
        ferroday_cage_testkit::require::premise_unmet("the host has no /etc/resolv.conf to bind");
    }
    present
}

#[test]
fn host_network_skips_the_loopback_and_may_bind_resolv_conf() {
    let cage = sh_in("/tmp").network(Network::Host).build().unwrap();
    assert!(!cage.plan.configure_loopback);
    assert_eq!(binds_resolv_conf(&cage), host_has_resolv_conf());

    let cage = sh_in("/tmp")
        .network(Network::Host)
        .resolv_conf(false)
        .build()
        .unwrap();
    assert!(!binds_resolv_conf(&cage));
    assert!(cage.plan.managed_placeholders.is_empty());
}

#[test]
fn nameservers_the_build_cannot_place_are_refused() {
    let one = [IpAddr::from([192, 0, 2, 53])];
    let err = sh_in("/tmp")
        .resolv_conf(false)
        .nameservers(one)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::ResolvConfContradiction)),
        "{err}"
    );
    let err = sh_in("/tmp")
        .managed_mounts(false)
        .nameservers(one)
        .build()
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::ManagedMountsContradiction {
                toggle: "nameservers"
            })
        ),
        "{err}"
    );
    let four = [1, 2, 3, 4].map(|last| IpAddr::from([192, 0, 2, last]));
    let err = sh_in("/tmp").nameservers(four).build().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::TooManyNameservers { count: 4, max: 3 })
        ),
        "{err}"
    );
    sh_in("/tmp")
        .nameservers(four.into_iter().take(3))
        .build()
        .expect("three is the most a resolv.conf is read for");
    for unspecified in [IpAddr::from([0, 0, 0, 0]), "::".parse().unwrap()] {
        let err = sh_in("/tmp")
            .nameservers([unspecified])
            .build()
            .unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::NameserverInvalid { .. })),
            "{err}"
        );
    }
}

#[test]
fn a_wait_for_nameservers_needs_a_file_that_names_them() {
    let wait = Duration::from_millis(29_500);
    let waiting = || sh_in("/tmp").resolver_wait(wait);
    assert_eq!(
        waiting().get_resolver_wait(),
        Some(Duration::from_secs(30)),
        "kept in whole seconds, rounded up"
    );
    for builder in [
        waiting(),
        waiting().network(Network::Host),
        waiting().resolv_conf(false),
    ] {
        let err = builder.build().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Config(ConfigError::ResolverWaitWithoutNameservers)
            ),
            "{err}"
        );
    }
    // A file of the caller's own is theirs to write the wait in, and a wait
    // taken back asks for nothing.
    let claimed = waiting().bind_ro("/etc/hosts", "/etc/resolv.conf");
    claimed.build().expect("the caller's file replaces it");
    let unset = waiting().resolver_wait(None);
    assert_eq!(unset.get_resolver_wait(), None);
    unset.build().expect("no wait is asked for");
}

#[test]
fn a_read_only_etc_takes_the_managed_resolv_conf_in() {
    // Making `/etc` read-only brings no tree of the caller's, so it claims
    // nothing in it, and the launch makes the file's target, which it could not
    // in a read-only tree, before it.
    let one = [IpAddr::from([192, 0, 2, 53])];
    let labels = |builder: CageBuilder| -> Vec<String> {
        let wanted = builder.get_resolv_conf();
        assert!(wanted, "a read-only path claims nothing");
        let plan = builder.build().unwrap().plan;
        let of_etc = |label: &&String| label.contains("/etc");
        plan.op_labels.iter().filter(of_etc).cloned().collect()
    };
    let named = || sh_in("/tmp").nameservers(one);
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    const READ_ONLY: &str = "\"/etc\" made read-only";
    assert_eq!(labels(named().read_only("/etc")), [RESOLV_CONF, READ_ONLY]);
    assert_eq!(
        labels(named().read_only("/etc/resolv.conf")),
        [RESOLV_CONF, "\"/etc/resolv.conf\" made read-only"],
    );
    // A tree mounted over it later is the one the file is in, so the file goes
    // in after that.
    assert_eq!(
        labels(
            named()
                .read_only("/etc")
                .hide("/etc")
                .bind_ro("/etc/hosts", "/etc/hosts")
                .read_only("/etc")
        ),
        [
            READ_ONLY,
            "hiding \"/etc\"",
            "\"/etc/hosts\" at \"/etc/hosts\", read-only",
            RESOLV_CONF,
            READ_ONLY,
        ],
    );
    // A path beneath `/etc` is no part of it.
    assert_eq!(
        labels(named().read_only("/etc/apk")),
        ["\"/etc/apk\" made read-only", RESOLV_CONF],
    );
    if resolv_conf_to_bind() {
        let host = sh_in("/tmp").network(Network::Host).read_only("/etc");
        assert_eq!(labels(host), [RESOLV_CONF, READ_ONLY]);
    }
}

#[test]
fn a_callers_own_resolv_conf_replaces_the_named_nameservers() {
    let one = [IpAddr::from([192, 0, 2, 53])];
    for claimed in [
        sh_in("/tmp").bind_ro("/etc/hosts", "/etc/resolv.conf"),
        sh_in("/tmp").bind_ro("/etc", "/etc"),
    ] {
        let claimed = claimed.nameservers(one);
        assert!(!claimed.get_resolv_conf());
        assert_eq!(
            placed_file(&claimed.build().unwrap(), "/etc/resolv.conf"),
            None
        );
    }
}

#[test]
fn under_the_host_root_the_file_goes_where_the_hosts_resolv_conf_leads() {
    if !resolv_conf_to_bind() {
        return;
    }
    let host_root = || Cage::builder().host_rootfs().command("/bin/sh");
    assert!(
        host_root().get_resolv_conf(),
        "the host's own root takes the file as any root does"
    );
    let leads = std::fs::canonicalize("/etc/resolv.conf").unwrap();
    let cage = host_root()
        .nameservers([IpAddr::from([192, 0, 2, 53])])
        .build()
        .expect("the file's target is the host's, or inside a hidden path");
    assert_eq!(
        placed_file(&cage, leads.to_str().unwrap()).as_deref(),
        Some("nameserver 192.0.2.53\n"),
    );
    // A host-network sandbox there binds nothing of the host's: the host's
    // file is in view already.
    let host = host_root().network(Network::Host).build().unwrap();
    assert!(!binds_resolv_conf(&host));
}

#[test]
fn a_callers_own_resolv_conf_mount_replaces_the_managed_one() {
    // The caller's mounts go last so their order is theirs, and a managed
    // mount pushed after them takes that back for the one target they were
    // most deliberate about: the sandbox's DNS would be the host's however
    // explicitly they said otherwise.
    if !resolv_conf_to_bind() {
        return;
    }
    let dir = Scratch::new("resolv-replaced");
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
    let rootfs = dir.to_str().unwrap();

    let cage = sh_in(rootfs)
        .network(Network::Host)
        .bind_ro(dir.join("etc/hosts"), "/etc/resolv.conf")
        .build()
        .unwrap();
    let binds: Vec<&String> = cage
        .plan
        .op_labels
        .iter()
        .filter(|label| label.contains("/etc/resolv.conf"))
        .collect();
    assert_eq!(binds.len(), 1, "one bind at the target, not two: {binds:?}");
    assert!(
        binds[0].contains("etc/hosts"),
        "the caller's own bind is the one in force: {binds:?}",
    );
    // Written a way the mount target reader normalizes, and the same
    // target, so the managed bind is still replaced.
    let cage = sh_in(rootfs)
        .network(Network::Host)
        .bind_ro(dir.join("etc/hosts"), "/etc/./resolv.conf")
        .build()
        .unwrap();
    assert_eq!(
        cage.plan
            .op_labels
            .iter()
            .filter(|label| label.contains("resolv.conf"))
            .count(),
        1,
    );

    // The same claim spelled through the raw escape hatch. `RawMount`
    // carries a source and the kernel's own flags, so a bind is expressible
    // there too -- and a caller who reaches for it has been more explicit
    // about the target than one who called `bind_ro`, not less.
    let cage = sh_in(rootfs)
        .network(Network::Host)
        .raw_mount(
            RawMount::new("/etc/resolv.conf")
                .source(dir.join("etc/hosts"))
                .flags(0x1000), // MS_BIND
        )
        .build()
        .unwrap();
    assert_eq!(
        cage.plan
            .op_labels
            .iter()
            .filter(|label| label.contains("resolv.conf"))
            .count(),
        1,
        "a raw mount at the target replaces the managed bind as a bind does",
    );
}

#[test]
fn a_callers_tree_over_etc_claims_resolv_conf_and_a_fresh_one_does_not() {
    // A bind of a host directory over /etc is the caller's /etc. The
    // managed bind's target would be created in it, which is the caller's
    // host directory: an empty file left there for good, or, for a
    // read-only bind, a launch that fails. It yields instead.
    if !resolv_conf_to_bind() {
        return;
    }
    let dir = Scratch::new("resolv-under-a-bind");
    std::fs::create_dir_all(dir.join("host-etc")).unwrap();
    for read_only in [false, true] {
        let builder = sh_in("/tmp").network(Network::Host);
        let builder = if read_only {
            builder.bind_ro(dir.join("host-etc"), "/etc")
        } else {
            builder.bind(dir.join("host-etc"), "/etc")
        };
        let cage = builder.build().unwrap();
        assert!(!binds_resolv_conf(&cage), "read-only: {read_only}");
        assert!(cage.plan.managed_placeholders.is_empty());
    }
    // A raw bind and a move bring a tree of the host's just the same.
    for flags in [0x1000, 0x2000] {
        let cage = sh_in("/tmp")
            .network(Network::Host)
            .raw_mount(
                RawMount::new("/etc")
                    .source(dir.join("host-etc"))
                    .flags(flags),
            )
            .build()
            .unwrap();
        assert!(!binds_resolv_conf(&cage), "flags {flags:#x}");
    }

    // A fresh filesystem over /etc is the sandbox's own, and the target is
    // created in it as it would be in the root: the managed bind stays.
    let cage = sh_in("/tmp")
        .network(Network::Host)
        .raw_mount(RawMount::new("/etc").fstype("tmpfs"))
        .build()
        .unwrap();
    assert!(binds_resolv_conf(&cage));
    assert!(
        cage.plan.managed_placeholders.is_empty(),
        "the target is created in the tmpfs, not in the root"
    );
}

#[test]
fn a_resolv_conf_target_the_launch_creates_is_recorded_for_removal() {
    // A bind needs its target to exist, so a rootfs shipping no resolv.conf
    // has one created. The plan records that path, which is how the caller
    // side knows to take it away once the sandbox is gone. A rootfs that
    // ships the file has nothing created and so nothing to remove.
    if !resolv_conf_to_bind() {
        return;
    }
    let dir = Scratch::new("resolv");
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    let rootfs = dir.to_str().unwrap();

    let created = sh_in(rootfs).network(Network::Host).build().unwrap();
    assert!(binds_resolv_conf(&created));
    let canonical = std::fs::canonicalize(&dir).unwrap();
    assert_eq!(
        (
            created.plan.managed_placeholders.layer(),
            created.plan.managed_placeholders.paths(),
        ),
        (canonical.clone(), vec![PathBuf::from("etc/resolv.conf")]),
        "a target the launch creates must be recorded for removal"
    );

    // The same rootfs named relative to the working directory records the
    // same canonical path. The removal happens whenever the handle drops,
    // which need not be in the directory the cage was built in, so a
    // relative path recorded here would later resolve somewhere else.
    let relative = relative_to_working_dir(&std::fs::canonicalize(&dir).unwrap());
    let named_relatively = sh_in(relative.to_str().unwrap())
        .network(Network::Host)
        .build()
        .unwrap();
    assert_eq!(
        named_relatively.plan.managed_placeholders.layer(),
        canonical,
        "a relatively named rootfs must still record an absolute root"
    );

    std::fs::write(dir.join("etc/resolv.conf"), b"nameserver 192.0.2.1\n").unwrap();
    let shipped = sh_in(rootfs).network(Network::Host).build().unwrap();
    assert!(binds_resolv_conf(&shipped));
    assert!(
        shipped.plan.managed_placeholders.is_empty(),
        "a file the rootfs ships is not the sandbox's to remove"
    );

    // An isolated network never binds it, so it never creates one either.
    let isolated = sh_in(rootfs).build().unwrap();
    assert!(!binds_resolv_conf(&isolated));
    assert!(isolated.plan.managed_placeholders.is_empty());
}

#[test]
fn an_overlay_root_records_the_placeholder_in_the_upper() {
    // The bind's target is created inside the pivoted root, which for an
    // overlay cage is the merged view, so the file lands in the upper. A
    // placeholder recorded against the lower would name a path that never
    // exists — a silent no-op leaving the upper with a resolver
    // configuration the base never had, which an export of that upper
    // carries onward.
    if !resolv_conf_to_bind() {
        return;
    }
    let dir = Scratch::new("resolv-overlay");
    let base = dir.join("base");
    let upper = dir.join("upper");
    std::fs::create_dir_all(base.join("etc")).unwrap();

    let built = Cage::builder()
        .overlay_rootfs(&base, &upper)
        .network(Network::Host)
        .command("/bin/sh")
        .build();
    let cage = match built {
        Ok(cage) => cage,
        // A host that cannot establish an unprivileged overlay refuses the
        // build, so there is no plan to assert against. Any other refusal
        // is this test's failure.
        Err(Error::Config(ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
            return;
        }
        Err(err) => panic!("the overlay sandbox builds: {err}"),
    };
    assert!(binds_resolv_conf(&cage));
    assert_eq!(
        (
            cage.plan.managed_placeholders.layer(),
            cage.plan.managed_placeholders.paths(),
        ),
        (
            std::fs::canonicalize(&upper).unwrap(),
            vec![PathBuf::from("etc/resolv.conf")],
        ),
        "an overlay root's placeholder belongs to the upper"
    );

    // A file any layer ships is not the sandbox's to create or remove,
    // even though the layer is not the one writes land in.
    std::fs::write(base.join("etc/resolv.conf"), b"nameserver 192.0.2.1\n").unwrap();
    let shipped = Cage::builder()
        .overlay_rootfs(&base, &upper)
        .network(Network::Host)
        .command("/bin/sh")
        .build()
        .unwrap();
    assert!(shipped.plan.managed_placeholders.is_empty());
}

/// Builds an overlay-rooted cage and returns the overlap it is refused for:
/// the layer, its path, the layer it lies within, and that one's path.
fn overlap_refusal(overlay: Overlay) -> (OverlayLayer, PathBuf, OverlayLayer, PathBuf) {
    match Cage::builder().overlay(overlay).command("/bin/sh").build() {
        Err(Error::Config(ConfigError::OverlayLayersOverlap {
            layer,
            path,
            within,
            within_path,
        })) => (layer, path, within, within_path),
        other => panic!("expected the layers to be refused as overlapping: {other:?}"),
    }
}

/// The names a directory holds, sorted, to show a refusal created nothing.
fn entries(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// The kernel mounts an upper beneath a lower, and every write the sandbox
/// made would land in the lower, so the build refuses it before it creates
/// the upper, its work directory, or the missing directories above them.
#[test]
fn an_upper_beneath_a_lower_is_refused_before_anything_is_created() {
    let (_scratch, base) = overlap_scratch("overlap-upper-in-lower");
    let before = entries(&base);
    for upper in [base.join("up"), base.join("new/deeper/up")] {
        assert_eq!(
            overlap_refusal(Overlay::new().lower(&base).upper(&upper)),
            (
                OverlayLayer::Upper,
                upper,
                OverlayLayer::Lower,
                base.clone()
            ),
        );
        assert_eq!(entries(&base), before, "the lower is untouched");
    }
}

#[test]
fn an_upper_that_is_a_lower_is_refused() {
    let (scratch, base) = overlap_scratch("overlap-upper-is-lower");
    let patches = scratch.join("patches");
    std::fs::create_dir(&patches).unwrap();
    let patches = std::fs::canonicalize(&patches).unwrap();
    assert_eq!(
        overlap_refusal(Overlay::new().lower(&base).lower(&patches).upper(&patches)),
        (
            OverlayLayer::Upper,
            patches.clone(),
            OverlayLayer::Lower,
            patches
        ),
    );
}

#[test]
fn a_work_directory_beneath_a_lower_is_refused() {
    let (scratch, base) = overlap_scratch("overlap-work-in-lower");
    let before = entries(&base);
    let upper = scratch.join("upper");
    assert_eq!(
        overlap_refusal(
            Overlay::new()
                .lower(&base)
                .upper(&upper)
                .work(base.join("work"))
        ),
        (
            OverlayLayer::Work,
            base.join("work"),
            OverlayLayer::Lower,
            base.clone()
        ),
    );
    assert_eq!(entries(&base), before, "the lower is untouched");
    assert!(!upper.exists(), "nor is the upper created");
}

#[test]
fn a_lower_beneath_the_upper_is_refused() {
    let (scratch, base) = overlap_scratch("overlap-lower-in-upper");
    let upper = std::fs::canonicalize(&*scratch).unwrap().join("upper");
    std::fs::create_dir_all(upper.join("patches")).unwrap();
    assert_eq!(
        overlap_refusal(
            Overlay::new()
                .lower(&base)
                .lower(upper.join("patches"))
                .upper(&upper)
        ),
        (
            OverlayLayer::Lower,
            upper.join("patches"),
            OverlayLayer::Upper,
            upper
        ),
    );
}

#[test]
fn a_lower_beneath_the_work_directory_is_refused() {
    let (scratch, base) = overlap_scratch("overlap-lower-in-work");
    let work = std::fs::canonicalize(&*scratch).unwrap().join("work");
    std::fs::create_dir_all(work.join("patches")).unwrap();
    assert_eq!(
        overlap_refusal(
            Overlay::new()
                .lower(&base)
                .lower(work.join("patches"))
                .upper(scratch.join("upper"))
                .work(&work)
        ),
        (
            OverlayLayer::Lower,
            work.join("patches"),
            OverlayLayer::Work,
            work
        ),
    );
}

#[test]
fn an_upper_and_a_work_directory_that_overlap_are_refused() {
    let (scratch, base) = overlap_scratch("overlap-upper-work");
    let root = std::fs::canonicalize(&*scratch).unwrap();
    let (upper, work) = (root.join("upper"), root.join("work"));
    for (upper, work, expected) in [
        // The work directory beneath the upper.
        (
            &upper,
            upper.join("work"),
            (
                OverlayLayer::Work,
                upper.join("work"),
                OverlayLayer::Upper,
                upper.clone(),
            ),
        ),
        // The upper beneath the work directory.
        (
            &work.join("upper"),
            work.clone(),
            (
                OverlayLayer::Upper,
                work.join("upper"),
                OverlayLayer::Work,
                work.clone(),
            ),
        ),
        // The two the same.
        (
            &upper,
            upper.clone(),
            (
                OverlayLayer::Work,
                upper.clone(),
                OverlayLayer::Upper,
                upper.clone(),
            ),
        ),
    ] {
        assert_eq!(
            overlap_refusal(Overlay::new().lower(&base).upper(upper).work(&work)),
            expected,
        );
    }
    assert!(!upper.exists() && !work.exists(), "nothing is created");
}

#[test]
fn two_lowers_that_overlap_are_refused() {
    let (_scratch, base) = overlap_scratch("overlap-lowers");
    let upper = base.parent().unwrap().join("upper");
    assert_eq!(
        overlap_refusal(
            Overlay::new()
                .lower(&base)
                .lower(base.join("etc"))
                .upper(&upper)
        ),
        (
            OverlayLayer::Lower,
            base.join("etc"),
            OverlayLayer::Lower,
            base.clone()
        ),
    );
    assert_eq!(
        overlap_refusal(Overlay::new().lower(&base).lower(&base).upper(&upper)),
        (OverlayLayer::Lower, base.clone(), OverlayLayer::Lower, base),
    );
}

/// The comparison is between the paths the mount names, so a symbolic link
/// above a layer is resolved, and so is a `..` among directories the build
/// would create.
#[test]
fn an_overlap_through_a_link_or_a_dot_dot_is_refused() {
    let (scratch, base) = overlap_scratch("overlap-spelled");
    let before = entries(&base);
    let link = scratch.join("link");
    std::os::unix::fs::symlink(&base, &link).unwrap();
    assert_eq!(
        overlap_refusal(Overlay::new().lower(&base).upper(link.join("up"))),
        (
            OverlayLayer::Upper,
            base.join("up"),
            OverlayLayer::Lower,
            base.clone()
        ),
    );
    assert_eq!(
        overlap_refusal(
            Overlay::new()
                .lower(&base)
                .upper(scratch.join("missing/../base/up"))
        ),
        (
            OverlayLayer::Upper,
            base.join("up"),
            OverlayLayer::Lower,
            base.clone()
        ),
    );
    assert_eq!(entries(&base), before, "the lower is untouched");
    assert!(!scratch.join("missing").exists(), "nothing is created");
}

/// The build of `builder`, or `None` where the host cannot establish an
/// unprivileged overlay, which the build refuses and the test skips.
fn built_with_overlays(builder: CageBuilder) -> Option<Cage> {
    match builder.build() {
        Ok(cage) => Some(cage),
        Err(Error::Config(ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
            None
        }
        Err(err) => panic!("the overlay sandbox builds: {err}"),
    }
}

/// Two overlays writing one upper, or one writing into another's lower, are
/// refused, the root's overlay among them, before anything is created; two
/// sharing a lower are not.
#[test]
fn overlays_that_reach_into_each_other_are_refused_before_anything_is_created() {
    let (scratch, base) = overlap_scratch("overlap-between-overlays");
    let tree = scratch.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let tree = std::fs::canonicalize(&tree).unwrap();
    let root = std::fs::canonicalize(&*scratch).unwrap();
    let refusal = |builder: CageBuilder| match builder.command("/bin/sh").build() {
        Err(Error::Config(ConfigError::OverlayLayersOverlap {
            layer,
            path,
            within,
            within_path,
        })) => (layer, path, within, within_path),
        other => panic!("expected the overlays to be refused as overlapping: {other:?}"),
    };

    // A mount's upper beneath the root overlay's lower.
    let into_root = root.join("base/etc/up");
    assert_eq!(
        refusal(
            Cage::builder()
                .overlay_rootfs(&base, root.join("root-up"))
                .overlay_at("/work", Overlay::new().lower(&tree).upper(&into_root)),
        ),
        (
            OverlayLayer::Upper,
            into_root,
            OverlayLayer::Lower,
            base.clone()
        ),
    );
    // Two mounts writing one upper.
    let shared = root.join("up");
    assert_eq!(
        refusal(
            Cage::builder()
                .rootfs(&base)
                .overlay_at("/a", Overlay::new().lower(&tree).upper(&shared))
                .overlay_at("/b", Overlay::new().lower(&tree).upper(&shared)),
        ),
        (
            OverlayLayer::Upper,
            shared.clone(),
            OverlayLayer::Upper,
            shared.clone()
        ),
    );
    // A mount's upper beneath another mount's lower.
    let into_tree = tree.join("up");
    assert_eq!(
        refusal(
            Cage::builder()
                .rootfs(&base)
                .overlay_at("/a", Overlay::new().lower(&tree).upper(root.join("a-up")))
                .overlay_at("/b", Overlay::new().lower(&base).upper(&into_tree)),
        ),
        (
            OverlayLayer::Upper,
            into_tree,
            OverlayLayer::Lower,
            tree.clone()
        ),
    );
    // A mount's lower beneath another mount's upper, which writes into it.
    let under_upper = tree.join("lower");
    std::fs::create_dir(&under_upper).unwrap();
    assert_eq!(
        refusal(
            Cage::builder()
                .rootfs(&base)
                .overlay_at("/a", Overlay::new().lower(&base).upper(&tree))
                .overlay_at(
                    "/b",
                    Overlay::new().lower(&under_upper).upper(root.join("b-up"))
                ),
        ),
        (
            OverlayLayer::Lower,
            under_upper,
            OverlayLayer::Upper,
            tree.clone()
        ),
    );
    for created in [
        "root-up",
        ".root-up.work",
        "up",
        ".up.work",
        "a-up",
        "b-up",
        ".b-up.work",
        ".tree.work",
    ] {
        assert!(!root.join(created).exists(), "{created} is not created");
    }
    assert!(!tree.join("up").exists(), "nothing is created in the tree");

    // Two mounts of one lower, each writing its own upper.
    let Some(_) = built_with_overlays(
        Cage::builder()
            .rootfs(&base)
            .overlay_at("/a", Overlay::new().lower(&tree).upper(root.join("a-up")))
            .overlay_at("/b", Overlay::new().lower(&tree).upper(root.join("b-up")))
            .command("/bin/sh"),
    ) else {
        return;
    };
    assert!(root.join("a-up").is_dir() && root.join("b-up").is_dir());
}

/// A file bind's target beneath an overlay mount is created in the
/// overlay's upper, and recorded there for removal, unless the overlay's
/// merged view already holds it or a mount of the sandbox's own beneath the
/// overlay takes it.
#[test]
fn a_target_beneath_an_overlay_mount_is_managed_in_its_upper() {
    let scratch = Scratch::new("overlay-mount-placeholder");
    let root = std::fs::canonicalize(&*scratch).unwrap();
    std::fs::create_dir_all(root.join("base/work")).unwrap();
    std::fs::create_dir_all(root.join("tree/shipped")).unwrap();
    std::fs::write(root.join("tree/shipped/file"), b"shipped\n").unwrap();
    let upper = root.join("upper");
    let overlay = || Overlay::new().lower(root.join("tree")).upper(&upper);
    let placeholders = |builder: CageBuilder| {
        built_with_overlays(builder.command("/bin/sh"))
            .map(|cage| cage.plan.managed_placeholders.clone())
    };

    let Some(managed) = placeholders(
        Cage::builder()
            .rootfs(root.join("base"))
            .overlay_at("/work", overlay())
            .bind_ro("/etc/hostname", "/work/sub/file"),
    ) else {
        return;
    };
    assert_eq!(
        managed.targets,
        [ManagedTarget {
            file: PathBuf::from("work/sub/file"),
            layer: upper.clone(),
            path: PathBuf::from("sub/file"),
            whiteout: false,
        }],
    );

    // The host's own root creates nothing in the host's tree, and a target
    // beneath an overlay mount there is created in the upper all the same.
    let tree = root.join("tree");
    let Some(managed) = placeholders(
        Cage::builder()
            .host_rootfs()
            .overlay_at(&tree, overlay())
            .bind_ro("/etc/hostname", tree.join("sub/file")),
    ) else {
        return;
    };
    assert_eq!(managed.paths(), [Path::new("sub/file")]);
    assert_eq!(managed.layer(), upper);

    // What the lower ships is not the launch's to create.
    let managed = placeholders(
        Cage::builder()
            .rootfs(root.join("base"))
            .overlay_at("/work", overlay())
            .bind_ro("/etc/hostname", "/work/shipped/file"),
    );
    assert!(managed.is_some_and(|managed| managed.is_empty()));

    // A tmpfs mounted beneath the overlay takes the target.
    let managed = placeholders(
        Cage::builder()
            .rootfs(root.join("base"))
            .overlay_at("/work", overlay())
            .raw_mount(
                RawMount::new("/work/scratch")
                    .fstype("tmpfs")
                    .source("tmpfs"),
            )
            .bind_ro("/etc/hostname", "/work/scratch/file"),
    );
    assert!(managed.is_some_and(|managed| managed.is_empty()));
}

/// An overlay mounted in the host's own root needs its target there, as a
/// bind does: the launch creates nothing in the host's tree. The target
/// here is in the host's `/usr`, outside the managed `/tmp`, where a
/// target is created in the sandbox's own tmpfs.
#[test]
fn an_overlay_mount_in_the_hosts_root_needs_its_target() {
    let scratch = Scratch::new("overlay-mount-host-target");
    let root = std::fs::canonicalize(&*scratch).unwrap();
    std::fs::create_dir(root.join("tree")).unwrap();
    let missing = PathBuf::from(format!(
        "/usr/share/ferroday-cage-missing-{}",
        crate::host::unique_hex()
    ));
    let built = Cage::builder()
        .host_rootfs()
        .overlay_at(
            &missing,
            Overlay::new()
                .lower(root.join("tree"))
                .upper(root.join("up")),
        )
        .command("/bin/sh")
        .build();
    assert!(
        matches!(
            &built,
            Err(Error::Config(ConfigError::MountTargetMissing { target, .. }))
                if *target == missing
        ),
        "{built:?}"
    );
}

#[test]
fn a_caller_file_bind_target_the_launch_creates_is_recorded_for_removal() {
    // A caller's file bind creates its target the same way the managed
    // resolv.conf bind does, and leaves the same residue if nothing takes
    // it away — an empty file the root never shipped, carried into an
    // export of the tree.
    let dir = Scratch::new("bind-placeholder");
    let rootfs = dir.join("rootfs");
    let source = dir.join("source");
    std::fs::create_dir_all(rootfs.join("etc")).unwrap();
    std::fs::create_dir_all(dir.join("host-etc")).unwrap();
    std::fs::write(&source, b"contents").unwrap();
    std::fs::write(rootfs.join("etc/shipped"), b"already here").unwrap();
    let canonical = std::fs::canonicalize(&rootfs).unwrap();
    let placeholders =
        |builder: CageBuilder| builder.build().unwrap().plan.managed_placeholders.clone();

    // The paths are recorded relative to the root's writable layer, and
    // resolved against a descriptor for it when the time comes to remove
    // them; the root is named once, canonically.
    let recorded = placeholders(
        Cage::builder()
            .rootfs(&rootfs)
            .command("/bin/sh")
            .bind_ro(&source, "/etc/created"),
    );
    assert_eq!(recorded.layer(), canonical);
    assert_eq!(recorded.paths(), [Path::new("etc/created")]);

    // A target the rootfs ships is not the launch's to create or remove.
    let cage = Cage::builder()
        .rootfs(&rootfs)
        .command("/bin/sh")
        .bind_ro(&source, "/etc/shipped");
    assert!(placeholders(cage).is_empty());

    // A symbolic link is an entry the rootfs ships, dangling or not: the
    // launch creates the target with `O_EXCL` and so leaves it alone. Read
    // as an absent file, a dangling one would record a placeholder for a
    // path the launch never wrote to, while the file it did create — at the
    // link's destination — went unrecorded and stayed.
    std::os::unix::fs::symlink("../var/absent", rootfs.join("etc/linked")).unwrap();
    std::os::unix::fs::symlink("shipped", rootfs.join("etc/resolvable")).unwrap();
    for target in ["/etc/linked", "/etc/resolvable"] {
        let cage = Cage::builder()
            .rootfs(&rootfs)
            .command("/bin/sh")
            .bind_ro(&source, target);
        assert!(
            placeholders(cage).is_empty(),
            "{target} is an entry the rootfs ships"
        );
    }

    // A target under an earlier mount is created inside that mount, not in
    // the rootfs directory on the host: in the managed tmpfs on /tmp, which
    // vanishes with the namespace, and in the caller's own bind source,
    // which is theirs.
    let cage = Cage::builder()
        .rootfs(&rootfs)
        .command("/bin/sh")
        .bind_ro(&source, "/tmp/under-a-tmpfs")
        .bind(dir.join("host-etc"), "/etc")
        .bind_ro(&source, "/etc/under-a-bind");
    assert!(placeholders(cage).is_empty());

    // A directory bind creates no file, so it contributes no placeholder;
    // the mount-point directory it creates stays.
    let cage = Cage::builder()
        .rootfs(&rootfs)
        .command("/bin/sh")
        .bind_ro(dir.join("host-etc"), "/mnt/data");
    assert!(placeholders(cage).is_empty());
}

#[test]
fn a_hide_covers_a_file_target_only_where_the_root_holds_the_hidden_path() {
    let dir = Scratch::new("hide-placeholder");
    let rootfs = dir.join("rootfs");
    let source = dir.join("source");
    std::fs::create_dir_all(rootfs.join("root")).unwrap();
    std::fs::write(&source, b"contents").unwrap();
    let hidden = || {
        Cage::builder()
            .rootfs(&rootfs)
            .command("/bin/sh")
            .hide("/root/.config")
            .bind_ro(&source, "/root/.config/git/config")
            .build()
            .unwrap()
            .plan
            .managed_placeholders
            .clone()
    };

    // Nothing at the hidden path: the hide mounts nothing, and the bind
    // creates its target in the root itself, which the root never held.
    assert_eq!(hidden().paths(), [Path::new("root/.config/git/config")]);

    // A directory there: the hide's tmpfs takes the target, and the target
    // goes with the namespace.
    std::fs::create_dir_all(rootfs.join("root/.config")).unwrap();
    assert!(hidden().is_empty());
}

#[test]
fn a_hide_of_a_path_the_host_lacks_covers_nothing_on_the_host_root() {
    const ABSENT: &str = "/ferroday-cage-test-hidden-absent";
    assert!(
        std::fs::symlink_metadata(ABSENT).is_err(),
        "{ABSENT} is free on this host"
    );
    let err = Cage::builder()
        .host_rootfs()
        .hide(ABSENT)
        .bind_ro("/etc/passwd", format!("{ABSENT}/passwd"))
        .command("/bin/true")
        .build()
        .unwrap_err();
    assert!(
        matches!(
            &err,
            Error::Config(ConfigError::MountTargetMissing { target, .. })
                if *target == Path::new(ABSENT).join("passwd")
        ),
        "{err:?}"
    );

    // A hidden path the host holds is the sandbox's own tmpfs, which the
    // target is created in.
    let cage = Cage::builder()
        .host_rootfs()
        .hide("/usr/share")
        .bind_ro("/etc/passwd", "/usr/share/ferroday-cage-test/passwd")
        .command("/bin/true")
        .build()
        .expect("a target beneath a hidden directory the host holds");
    let at = cage
        .plan
        .op_labels
        .iter()
        .position(|label| label.contains("/usr/share/ferroday-cage-test/passwd"))
        .expect("the bind is planned");
    assert_eq!(
        cage.plan.ops[at].create_file.as_deref(),
        Some(c"usr/share/ferroday-cage-test/passwd")
    );
}

#[test]
fn a_hide_of_nothing_in_a_filesystem_of_the_sandboxes_own_covers_nothing() {
    // `/home` and `/run` are hidden on the host root by default, so a hide
    // beneath one finds nothing unless something was put there first, and a
    // later target beneath it has every directory on the way to make.
    let dirs = |builder: CageBuilder, target: &str| -> Vec<String> {
        let plan = builder
            .bind_ro("/etc/passwd", target)
            .command("/bin/true")
            .build()
            .expect("a target inside a hidden directory")
            .plan;
        let label = format!("at {target:?}");
        let labelled = |named: &String| named.contains(&label);
        let at = plan.op_labels.iter().position(labelled).expect("planned");
        let named = |dir: &mechanism::MountDir| dir.leaf.to_string_lossy().into_owned();
        plan.ops[at].dirs.iter().map(named).collect()
    };
    let root = || Cage::builder().host_rootfs();
    let config = "/home/someone/.ssh/config";
    assert_eq!(dirs(root(), config), ["someone", ".ssh"]);
    let hidden = root().hide("/home/someone/.ssh");
    assert_eq!(dirs(hidden, config), ["someone", ".ssh"]);
    // Something put there first is what the hide covers, and the target is made
    // in the hide.
    let found = root()
        .bind_ro("/etc", "/home/someone/.ssh")
        .hide("/home/someone/.ssh");
    assert_eq!(dirs(found, config), Vec::<String>::new());
    let beneath = root()
        .bind_ro("/etc/hosts", "/home/someone/.ssh/hosts")
        .hide("/home/someone/.ssh");
    assert_eq!(
        dirs(beneath, "/home/someone/.ssh/new/config"),
        ["new"],
        "the directory made for an earlier target is there to hide",
    );
}

#[test]
fn a_root_internal_absolute_symlink_is_judged_inside_the_root() {
    // A rootfs may hold an absolute symbolic link — an unpacked tarball is
    // entitled to ship `./absolute -> /etc`, and any image taken from a
    // systemd-resolved host ships `/etc/resolv.conf` as one. The launch
    // resolves its mount targets against the new-root descriptor with
    // RESOLVE_IN_ROOT, so such a link lands inside the rootfs; the
    // bookkeeping here has to agree, or it records a path the launch never
    // wrote to and answers a question about the host's filesystem instead.
    let dir = Scratch::new("placeholder-in-root");
    let rootfs = dir.join("rootfs");
    let source = dir.join("source");
    std::fs::create_dir_all(rootfs.join("real")).unwrap();
    std::fs::write(&source, b"contents").unwrap();
    // `/absolute` inside the rootfs points at `/real` inside the rootfs.
    std::os::unix::fs::symlink("/real", rootfs.join("absolute")).unwrap();
    // The same name exists on the host and holds a file, so a judgement
    // made against the host's root would read the target as already
    // shipped and record nothing.
    std::fs::create_dir_all(dir.join("host-side/real")).unwrap();
    std::fs::write(dir.join("host-side/real/entry"), b"host").unwrap();

    let placeholders =
        |builder: CageBuilder| builder.build().unwrap().plan.managed_placeholders.clone();
    let recorded = placeholders(
        Cage::builder()
            .rootfs(&rootfs)
            .command("/bin/sh")
            .bind_ro(&source, "/absolute/entry"),
    );
    assert_eq!(
        recorded.paths(),
        [Path::new("real/entry")],
        "a target behind a root-internal absolute symlink is the launch's to create, where \
         the link leads"
    );

    // And once the rootfs ships it — at the path the link resolves to
    // inside the rootfs — there is nothing for the launch to create.
    std::fs::write(rootfs.join("real/entry"), b"shipped").unwrap();
    assert!(
        placeholders(
            Cage::builder()
                .rootfs(&rootfs)
                .command("/bin/sh")
                .bind_ro(&source, "/absolute/entry"),
        )
        .is_empty(),
        "the link must resolve inside the rootfs, where the entry now is"
    );
}

#[test]
fn a_managed_mount_point_carries_the_mode_of_the_directory_it_stands_for() {
    // The mount hides the mode for as long as it is established, but the
    // mount point outlives the sandbox: a `/tmp` the sandbox creates must be
    // the 1777 directory `/tmp` is, not a 0755 one nothing unprivileged can
    // write to.
    let cage = sh_in("/tmp").build().unwrap();
    let mode_of = |target: &str| -> RawMode {
        let (op, _) = cage
            .plan
            .ops
            .iter()
            .zip(&cage.plan.op_labels)
            .find(|(_, label)| label.as_str() == target)
            .unwrap_or_else(|| panic!("no {target} op in {:?}", cage.plan.op_labels));
        op.dirs.last().expect("a mount point to create").mode
    };
    assert_eq!(mode_of("/tmp"), 0o1777);
    assert_eq!(mode_of("/dev/shm"), 0o1777);
    assert_eq!(mode_of("/dev"), 0o755);
    assert_eq!(mode_of("/proc"), 0o755);
    // devpts's `mode=` is the mode of the pseudo-terminals it allocates,
    // not of its own root, so its mount point is an ordinary directory.
    assert_eq!(mode_of("/dev/pts"), 0o755);

    // An ancestor created on the way to a mount point is an ordinary
    // directory whatever the mount point itself is.
    let cage = sh_in("/tmp")
        .bind("/etc/hostname", "/a/b/hostname")
        .build()
        .expect("a file bind into fresh directories builds");
    let (op, _) = cage
        .plan
        .ops
        .iter()
        .zip(&cage.plan.op_labels)
        .find(|(_, label)| label.ends_with("at \"/a/b/hostname\""))
        .expect("the bind op");
    assert_eq!(op.dirs.len(), 2, "both /a and /a/b are created");
    assert!(op.dirs.iter().all(|dir| dir.mode == 0o755));
}

/// Under the host's own root, a link of the caller's can be made only
/// inside a filesystem the sandbox mounts, and a bind target outside one
/// creates nothing: its directories are not made, and one missing is
/// refused.
#[test]
fn the_host_root_creates_mount_targets_only_inside_the_sandbox_s_own_filesystems() {
    let refused = Cage::builder()
        .host_rootfs()
        .symlink("/usr/bin/env", "/usr/local/bin/ferroday-cage-test-link")
        .command("/bin/true")
        .build()
        .unwrap_err();
    assert!(
        matches!(
            &refused,
            Error::Config(ConfigError::SymlinkInHostRoot { path, .. })
                if path == Path::new("/usr/local/bin/ferroday-cage-test-link")
        ),
        "{refused:?}"
    );
    assert!(
        std::error::Error::source(&refused)
            .and_then(std::error::Error::source)
            .is_none(),
        "nothing failed beneath the refusal: {refused:?}",
    );

    let cage = Cage::builder()
        .host_rootfs()
        .symlink("/usr/bin/env", "/tmp/links/env")
        .bind_ro("/etc/passwd", "/home/user/passwd")
        .bind_ro("/usr", "/usr")
        .command("/bin/true")
        .build()
        .expect("targets inside the sandbox's own filesystems, or present on the host");
    let op = |label: &str| {
        let at = cage
            .plan
            .op_labels
            .iter()
            .position(|named| named.contains(label))
            .expect("the op is planned");
        &cage.plan.ops[at]
    };
    // The link's directory is made inside the managed /tmp.
    let link = op("symlink at \"/tmp/links/env\"");
    assert_eq!(link.dirs.len(), 1, "{:?}", link.dirs);
    assert_eq!(link.dirs[0].leaf.as_bytes(), b"links");
    // The file target is made inside the hidden /home, its directory too.
    let file = op("/home/user/passwd");
    assert_eq!(file.dirs.len(), 1, "{:?}", file.dirs);
    assert_eq!(file.create_file.as_deref(), Some(c"home/user/passwd"));
    // The host's own /usr is the target, and nothing is made for it.
    let usr = op("\"/usr\" at \"/usr\"");
    assert!(usr.dirs.is_empty() && usr.create_file.is_none());
}

#[test]
fn on_the_host_root_a_target_beneath_two_covers_is_placed_by_the_later() {
    // A directory bound inside a hidden one, the hide a tmpfs of the
    // sandbox's own: a target beneath the bind is in the bind's source, which
    // the launch creates nothing in, rather than in the tmpfs, which it would.
    let source = Scratch::new("host-root-later-cover");
    let build = || {
        Cage::builder()
            .host_rootfs()
            .hide("/usr/share")
            .bind(source.path(), "/usr/share/ferroday-cage-test")
            .bind_ro("/etc/passwd", "/usr/share/ferroday-cage-test/sub/passwd")
            .command("/bin/true")
            .build()
    };
    let missing = build().unwrap_err();
    assert!(
        matches!(
            &missing,
            Error::Config(ConfigError::MountTargetMissing { target, .. })
                if *target == Path::new("/usr/share/ferroday-cage-test/sub/passwd")
        ),
        "{missing:?}"
    );

    std::fs::create_dir(source.join("sub")).unwrap();
    std::fs::write(source.join("sub/passwd"), b"").unwrap();
    let cage = build().expect("the target stands in the bind's source");
    let at = cage
        .plan
        .op_labels
        .iter()
        .position(|label| label.contains("/usr/share/ferroday-cage-test/sub/passwd"))
        .expect("the bind is planned");
    let op = &cage.plan.ops[at];
    assert!(op.dirs.is_empty() && op.create_file.is_none(), "{op:?}");
}

#[test]
fn an_overlay_without_a_lower_names_what_is_missing() {
    // "no rootfs was provided" reads as an oversight to an author who
    // provided an overlay table and forgot its base layer.
    let err = Cage::builder()
        .overlay(Overlay::new().upper("/tmp/upper"))
        .command("/bin/sh")
        .build()
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::OverlayLowerMissing { target: None })
        ),
        "{err}"
    );
}

#[test]
fn an_overlay_mounted_at_a_path_is_refused_by_that_path() {
    // A profile can hold several, beside an overlay root or without one, so a
    // refusal says which it is of.
    let scratch = Scratch::new("overlay-at-path-refused");
    let deep = (0..=crate::mechanism::MAX_LOWERS)
        .fold(Overlay::new(), |overlay, _| overlay.lower(&*scratch));
    for (overlay, says) in [
        (
            Overlay::new().upper(scratch.join("upper")),
            "the overlay at \"/work\" names no lower layer to mount over",
        ),
        (
            Overlay::new().lower(&*scratch),
            "the overlay at \"/work\" names no upper layer for its writes",
        ),
        (
            deep.upper(scratch.join("upper")),
            "the overlay at \"/work\" stacks 161 lowers, more than the 160 a launch can mount",
        ),
    ] {
        match sh_in("/tmp").overlay_at("/work", overlay).build() {
            Err(Error::Config(err)) => assert_eq!(err.to_string(), says),
            other => panic!("{says}: {other:?}"),
        }
    }
}

#[test]
fn an_overlay_layer_at_the_filesystem_root_is_refused_by_its_layer() {
    // `/` has no parent, so there is nowhere for the work directory beside
    // the upper or for the host preflight's scratch entries — and an upper
    // there would put the sandbox's writes over the whole host root. The
    // refusal names the layer the path was given for.
    let scratch = Scratch::new("overlay-layer-root");
    let err = Cage::builder()
        .overlay_rootfs(&*scratch, "/")
        .command("/bin/sh")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::OverlayLayerIsRoot { layer, path }) => {
            assert_eq!(
                (layer, path.as_path()),
                (OverlayLayer::Upper, Path::new("/"))
            );
        }
        other => panic!("unexpected error: {other}"),
    }

    let err = Cage::builder()
        .overlay(
            Overlay::new()
                .lower(&*scratch)
                .upper(scratch.join("upper"))
                .work("/"),
        )
        .command("/bin/sh")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::OverlayLayerIsRoot { layer, path }) => {
            assert_eq!(
                (layer, path.as_path()),
                (OverlayLayer::Work, Path::new("/"))
            );
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(
        !scratch.join("upper").exists(),
        "a refused build leaves no upper behind"
    );
}

#[test]
fn a_build_refused_for_any_reason_leaves_no_layer_directory_behind() {
    // The layer directories are the one thing a build creates on the host,
    // so they are created once everything else has been accepted.
    let scratch = Scratch::new("overlay-refused");
    let base = scratch.join("base");
    std::fs::create_dir(&base).unwrap();
    let upper = scratch.join("fresh/parent/upper");
    let err = Cage::builder()
        .overlay_rootfs(&base, &upper)
        .command("/bin/sh")
        .hostname("")
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::HostnameInvalid { .. })),
        "{err}"
    );
    assert!(!scratch.join("fresh").exists(), "nothing was created");

    // A refusal inside the overlay's own preparation is made before the
    // layers' parents are created: a stack deeper than a launch can mount.
    let deep = (0..crate::mechanism::MAX_LOWERS).fold(Overlay::new().lower(&base), |overlay, _| {
        overlay.lower(&base)
    });
    let err = Cage::builder()
        .overlay(deep.upper(&upper))
        .command("/bin/sh")
        .build()
        .unwrap_err();
    match err {
        Error::Config(ConfigError::OverlayTooManyLowers { count, max, target }) => {
            assert_eq!((count, max), (crate::mechanism::MAX_LOWERS + 1, 160));
            assert_eq!(target, None);
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(
        !scratch.join("fresh").exists(),
        "nothing is created for the upper"
    );
}

#[test]
fn a_layer_refused_after_creation_is_removed_again() {
    // A caller-named work directory on another filesystem is refused once
    // both layer directories exist, since the device comparison needs them;
    // the refusal takes both away again, and the parents created for them.
    let scratch = Scratch::new("overlay-exdev");
    let other = Path::new("/dev/shm");
    let device = |path: &Path| rustix::fs::stat(path).map(|stat| stat.st_dev);
    let (Ok(here), Ok(there)) = (device(&scratch), device(other)) else {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("no second filesystem to place the work directory on");
        return;
    };
    if here == there {
        ferroday_cage_testkit::require::premise_unmet(
            "/dev/shm shares the scratch directory's filesystem",
        );
        return;
    }
    let elsewhere = other.join(format!("fcage-exdev-{}", crate::host::unique_hex()));
    let base = scratch.join("base");
    std::fs::create_dir(&base).unwrap();
    let upper = scratch.join("fresh/upper");
    let built = Cage::builder()
        .overlay(
            Overlay::new()
                .lower(&base)
                .upper(&upper)
                .work(elsewhere.join("work")),
        )
        .command("/bin/sh")
        .build();
    let leftover = elsewhere.exists();
    let _ = crate::provision::remove_tree(&elsewhere, &IdentityMap::Single, None);
    match built {
        Err(Error::Config(ConfigError::OverlayWorkOnAnotherFilesystem { work, .. })) => {
            assert_eq!(work, elsewhere.join("work"));
        }
        Err(Error::Config(ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
            return;
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(!leftover, "the work directory and its parent are removed");
    assert!(
        !scratch.join("fresh").exists(),
        "so are the upper and its parent"
    );
}

#[test]
fn a_layer_path_holding_an_option_separator_is_frozen_as_named() {
    // The launch hands the kernel each layer as a descriptor, so nothing
    // the overlay's option syntax gives a meaning to, a `\`, a `:` or a
    // `,`, is read in a layer's path.
    let scratch = Scratch::new("overlay-separators");
    let base = scratch.join("ba:se");
    std::fs::create_dir(&base).unwrap();
    let built = Cage::builder()
        .overlay_rootfs(&base, scratch.join(r"up\x,y"))
        .command("/bin/sh")
        .build();
    let cage = match built {
        Ok(cage) => cage,
        Err(Error::Config(ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
            return;
        }
        Err(err) => panic!("unexpected error: {err}"),
    };
    let RootPlan::Overlay { overlay, .. } = &cage.plan.root else {
        panic!("an overlay-rooted cage plans an overlay root");
    };
    let canonical = std::fs::canonicalize(&*scratch).unwrap();
    assert_eq!(overlay.lower_paths(), [canonical.join("ba:se")]);
    assert_eq!(overlay.upper_path(), canonical.join(r"up\x,y"));
    assert_eq!(overlay.work_path(), canonical.join(r".up\x,y.work"));
    assert!(scratch.join(r"up\x,y").is_dir());
}

/// Under the single-identity map a command's host user is the caller,
/// whatever uid it holds inside: a presented uid of 1000 is the caller's
/// own uid on the host, not the host id a map's extent would give 1000,
/// which is what holds a root caller to `RlimitRootExempt` through
/// `present_as`.
#[test]
fn under_the_single_map_the_command_s_host_user_is_the_caller() {
    let caller = rustix::process::geteuid().as_raw();
    for inside in [0, 1000] {
        assert_eq!(
            command_host_uid(&IdentityPlan::Single, inside),
            Some(caller),
            "inside uid {inside}"
        );
    }
}

/// A request with two faults reports the one the command's lowering checks
/// first: the environment, before the arguments and the resource limits.
/// A restriction's goes through the same lowering.
#[test]
fn a_sandbox_with_two_faults_reports_its_environment_first() {
    let base = || Cage::builder().rootfs("/r").command("/bin/sh");
    for builder in [
        base().arg("a\0b"),
        base().rlimit(Resource::OpenFiles, Limit::of(10), Limit::of(5)),
    ] {
        let err = builder.env("BAD=NAME", "x").build().unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::EnvNameInvalid { .. })),
            "{err:?}"
        );
    }
}

/// A configuration with several faults reports the one `build` checks first,
/// and nothing is created on the host for any of them.
///
/// Each rung below is a fault and the refusal it draws, in the order `build`
/// reports them: what the configuration contradicts in itself, the root it
/// names, the command and what it runs with, the root and the mounts as the
/// host holds them, the identity, the nested namespace, the hardening, and
/// last the overlay's layers, the one thing a build creates. The
/// configuration starts with every fault and loses the one just reported,
/// down to one that builds. A fault is applied after the faults below it, as
/// the last word on whatever setting they share, and is stated so that it
/// leaves them standing.
#[test]
fn a_configuration_with_several_faults_reports_the_one_build_checks_first() {
    type Fault<'a> = (
        &'static str,
        Box<dyn Fn(CageBuilder) -> CageBuilder + 'a>,
        fn(&ConfigError) -> bool,
    );

    let scratch = Scratch::new("build-fault-order");
    let base = scratch.join("base");
    std::fs::create_dir(&base).unwrap();
    let absent = scratch.join("absent");
    let fresh = scratch.join("fresh");
    let upper = fresh.join("upper");
    let sound = || {
        Cage::builder()
            .overlay_rootfs(&base, &upper)
            .command("/bin/sh")
    };
    // Four servers where three are read, one of them the unspecified address.
    let servers = || -> [IpAddr; 4] {
        [
            "0.0.0.0".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            "10.0.0.3".parse().unwrap(),
        ]
    };
    // A range map of the one id 0, which a delegate resolves as it is asked.
    let ranged = || {
        let own = || {
            vec![crate::IdRange {
                inside: 0,
                outside: 1000,
                count: 1,
            }]
        };
        IdentityMap::ranges(own(), own())
    };

    let mut faults: Vec<Fault<'_>> = vec![
        (
            "a managed mount asked for with the profile declined",
            Box::new(|builder| builder.managed_mounts(false).mount_proc(true)),
            |err| {
                matches!(
                    err,
                    ConfigError::ManagedMountsContradiction {
                        toggle: "mount_proc"
                    }
                )
            },
        ),
        (
            "nameservers for a resolv.conf that is declined",
            Box::new(|builder| builder.resolv_conf(false).nameservers(servers())),
            |err| matches!(err, ConfigError::ResolvConfContradiction),
        ),
        (
            "a size for a /tmp that is declined",
            Box::new(|builder| builder.mount_tmp(false)),
            |err| matches!(err, ConfigError::TmpfsSizeContradiction { .. }),
        ),
        (
            "a size that is no size",
            Box::new(|builder| builder.tmp_size(0)),
            |err| matches!(err, ConfigError::TmpfsSizeInvalid { size: 0, .. }),
        ),
        (
            "writable mounts that run nothing, and a command left to mount its own",
            Box::new(|builder| builder.noexec_writable(true).mount_filter(false)),
            |err| {
                matches!(
                    err,
                    ConfigError::NoexecWritableContradiction {
                        setting: "mount_filter"
                    }
                )
            },
        ),
        (
            "more nameservers than are read",
            Box::new(|builder| builder.nameservers(servers())),
            |err| matches!(err, ConfigError::TooManyNameservers { count: 4, max: 3 }),
        ),
        (
            "the unspecified address as a nameserver",
            Box::new(|builder| builder.nameservers(servers().into_iter().take(1))),
            |err| matches!(err, ConfigError::NameserverInvalid { .. }),
        ),
        (
            "a wait for nameservers that are not named",
            Box::new(|builder| builder.resolver_wait(Duration::from_secs(60))),
            |err| matches!(err, ConfigError::ResolverWaitWithoutNameservers),
        ),
        (
            "two roots named, as a profile can name them",
            Box::new(|mut builder| {
                builder.empty_rootfs = true;
                builder.host_rootfs = true;
                builder
            }),
            |err| matches!(err, ConfigError::RootContradiction),
        ),
        (
            "no root named",
            Box::new(|mut builder| {
                builder.rootfs = None;
                builder.overlay = None;
                builder
            }),
            |err| matches!(err, ConfigError::RootfsMissing),
        ),
        (
            "an empty command",
            Box::new(|builder| builder.command("")),
            |err| matches!(err, ConfigError::CommandMissing),
        ),
        (
            "a variable's name holding an equals sign",
            Box::new(|builder| builder.env("BAD=NAME", "x")),
            |err| matches!(err, ConfigError::EnvNameInvalid { .. }),
        ),
        (
            "a bare command and a PATH with no absolute entry",
            Box::new(|builder| {
                builder
                    .command("sh")
                    .path_lookup(true)
                    .env("PATH", "relative")
            }),
            |err| matches!(err, ConfigError::SearchPathUnusable { .. }),
        ),
        (
            "an argument holding a NUL",
            Box::new(|builder| builder.arg("a\0b")),
            |err| matches!(err, ConfigError::EmbeddedNul { .. }),
        ),
        (
            "a soft limit above its hard limit",
            Box::new(|builder| builder.rlimit(Resource::OpenFiles, Limit::of(10), Limit::of(5))),
            |err| matches!(err, ConfigError::RlimitInvalid { .. }),
        ),
        (
            "a cgroup limit with no cgroup to hold it",
            Box::new(|builder| builder.cgroup_limit(crate::CgroupLimit::PidsMax(8))),
            |err| matches!(err, ConfigError::CgroupLimitInvalid { .. }),
        ),
        (
            "an empty hostname",
            Box::new(|builder| builder.hostname("")),
            |err| matches!(err, ConfigError::HostnameInvalid { .. }),
        ),
        (
            "a relative working directory",
            Box::new(|builder| builder.current_dir("relative")),
            |err| matches!(err, ConfigError::WorkdirNotAbsolute { .. }),
        ),
        (
            "a root that is not there",
            Box::new(|builder| builder.overlay_rootfs(&absent, &upper)),
            |err| matches!(err, ConfigError::RootfsUnusable { .. }),
        ),
        (
            "a path taken back that nothing hides",
            Box::new(|builder| builder.reveal("/home")),
            |err| matches!(err, ConfigError::RevealUnhidden { .. }),
        ),
        (
            "a bind whose source is not there",
            Box::new(|builder| builder.bind(&absent, "/mnt")),
            |err| matches!(err, ConfigError::BindSourceUnusable { .. }),
        ),
        (
            "a presented identity under a range map",
            Box::new(|builder| {
                builder
                    .identity_map(ranged())
                    .id_mapper(Scripted::requested())
                    .present_as(PresentedIdentity::ids(1000, 1000))
            }),
            |err| matches!(err, ConfigError::PresentAsWithRangeMap),
        ),
        (
            "a range map its delegate refuses",
            Box::new(|builder| {
                builder
                    .identity_map(ranged())
                    .id_mapper(Scripted::refusing("refused"))
            }),
            |err| matches!(err, ConfigError::IdentityMapUnavailable { .. }),
        ),
        (
            "a run-as identity the map does not hold",
            Box::new(|builder| {
                builder
                    .identity_map(ranged())
                    .id_mapper(Scripted::requested())
                    .run_as(Identity::new(5, 5))
            }),
            |err| {
                matches!(
                    err,
                    ConfigError::RunAsUnmapped {
                        id: 5,
                        space: "uid"
                    }
                )
            },
        ),
        (
            "no procfs for the nested map to be written through",
            Box::new(|builder| builder.mount_proc(false)),
            |err| matches!(err, ConfigError::NestedUsernsNeedsProcfs),
        ),
    ];
    #[cfg(feature = "hardening")]
    faults.push((
        "a Landlock grant of no access",
        Box::new(|builder| builder.landlock_fs(crate::hardening::FsAccess::empty(), "/srv")),
        |err| matches!(err, ConfigError::LandlockGrantEmpty { .. }),
    ));
    faults.push((
        "an upper layer inside its lower",
        Box::new(|builder| builder.overlay_rootfs(&base, base.join("upper"))),
        |err| matches!(err, ConfigError::OverlayLayersOverlap { .. }),
    ));

    for (rung, (fault, _, is_its_refusal)) in faults.iter().enumerate() {
        let builder = faults[rung..]
            .iter()
            .rev()
            .fold(sound(), |builder, (_, apply, _)| apply(builder));
        match builder.build() {
            Err(Error::Config(err)) if is_its_refusal(&err) => {}
            Err(err) => panic!("{fault}: refused for another reason: {err:?}"),
            Ok(_) => panic!("{fault}: the configuration built"),
        }
        assert!(!fresh.exists(), "{fault}: something was created");
    }

    match sound().build() {
        Ok(_) => assert!(upper.is_dir(), "the upper layer is created"),
        // A host that cannot establish an unprivileged overlay refuses the
        // sound configuration too, once everything else has accepted it.
        Err(Error::Config(ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
        }
        Err(err) => panic!("the sound configuration builds: {err}"),
    }
}

#[cfg(feature = "hardening")]
#[test]
fn a_descriptor_limit_with_no_room_for_the_reports_listener_is_refused() {
    use crate::hardening::{SeccompPolicy, SeccompRules};
    let limited = |soft: u64| sh_in("/tmp").rlimit(Resource::OpenFiles, soft, 4096);
    let reported = |builder: CageBuilder| {
        builder
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .seccomp_reports(true)
    };
    let needed = |builder: CageBuilder| match builder.build() {
        Err(Error::Config(ConfigError::SeccompReportsDescriptorLimit { needed, .. })) => needed,
        other => panic!("the limit is refused: {other:?}"),
    };
    let least = needed(reported(limited(3)));
    reported(limited(least)).build().expect("room for it");
    assert_eq!(needed(reported(limited(least - 1))), least);
    // Without a PID namespace the command stage keeps a descriptor for each file
    // the sandbox's mounts cover, the managed devices among them.
    let shared = || reported(limited(3)).pid_namespace(false);
    let files = needed(shared()) - least;
    assert!(files >= 6, "{files}");
    let bound = shared().bind_ro("/etc/hosts", "/etc/hosts");
    assert_eq!(needed(bound), least + files + 1);
    // A launch that reports nothing sets any limit.
    limited(0).build().expect("nothing is opened under it");
}

/// A cgroup v2 hierarchy mounted at `/sys/fs/cgroup` and bound again at
/// `/run/cg`, with the filesystem options `options`, beside a root and a
/// procfs.
fn cgroup_table(options: &str) -> Vec<u8> {
    format!(
        "28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw\n\
         22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n\
         31 28 0:27 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 {options}\n\
         40 28 0:27 /user.slice /run/cg rw,nosuid shared:9 - cgroup2 cgroup2 {options}\n"
    )
    .into_bytes()
}

#[test]
fn a_view_of_an_undelegated_cgroup_hierarchy_is_refused_unless_clone3_is() {
    let undelegated = cgroup_table("rw,memory_recursiveprot");
    let delegated = cgroup_table("rw,nsdelegate,memory_recursiveprot");
    let view_of = |path: &str| HostView {
        named: PathBuf::from(path),
        resolved: Some(PathBuf::from(path)),
    };
    let judged = |views: Vec<HostView>, clone3_refused: bool, table: Option<&[u8]>| {
        ensure_cgroup_kept(clone3_refused, || views, || table.map(<[u8]>::to_vec))
    };
    let kept = |view: &str, clone3_refused: bool, table: &[u8]| {
        judged(vec![view_of(view)], clone3_refused, Some(table))
    };
    let mount_of = |result: Result<(), ConfigError>| match result {
        Err(ConfigError::CgroupHierarchyInView { mount, .. }) => mount,
        other => panic!("the view is refused: {other:?}"),
    };
    // The host's own root, a directory above a mount, a directory inside one,
    // and a mount point itself, each a view of the hierarchy.
    for (view, mount) in [
        ("/", "/sys/fs/cgroup"),
        ("/sys", "/sys/fs/cgroup"),
        ("/sys/fs/cgroup/user.slice", "/sys/fs/cgroup"),
        ("/run", "/run/cg"),
        ("/run/cg", "/run/cg"),
    ] {
        assert_eq!(
            mount_of(kept(view, false, &undelegated)),
            Some(PathBuf::from(mount)),
            "{view}"
        );
        // nsdelegate holds the move to the sandbox's cgroup namespace, and a
        // policy that lets no clone3 run refuses it.
        assert!(kept(view, false, &delegated).is_ok(), "{view}");
        assert!(kept(view, true, &undelegated).is_ok(), "{view}");
    }
    // Paths apart from every mount of it, a name that only begins like one
    // among them.
    for view in ["/srv/root", "/sys/fs/cgroupx", "/run/cgroup"] {
        assert!(kept(view, false, &undelegated).is_ok(), "{view}");
    }
    // A table that cannot be read leaves the first view in doubt, and no view
    // leaves nothing to doubt.
    let unread = judged(vec![view_of("/srv/root")], false, None);
    assert!(
        matches!(&unread, Err(ConfigError::CgroupHierarchyInView { view, mount: None })
            if view == Path::new("/srv/root")),
        "{unread:?}"
    );
    assert!(judged(Vec::new(), false, None).is_ok());
    // Neither is read where a policy that lets no clone3 run has decided it,
    // nor the table where there is no view for it to decide.
    let unasked = || panic!("nothing the table says is wanted");
    assert!(ensure_cgroup_kept(true, || panic!("no view is wanted"), unasked).is_ok());
    assert!(ensure_cgroup_kept(false, Vec::new, unasked).is_ok());
    // A path that cannot be resolved could name anything by the launch.
    let unresolved = || HostView {
        named: PathBuf::from("/srv/gone"),
        resolved: None,
    };
    let refused = judged(vec![unresolved()], false, Some(&undelegated));
    assert_eq!(mount_of(refused), Some(PathBuf::from("/sys/fs/cgroup")));
    assert!(judged(vec![unresolved()], false, Some(&delegated)).is_ok());
}

#[test]
fn a_raw_bind_s_source_is_judged_by_what_it_names() {
    // The kernel follows a raw mount's source as it was given, through a link,
    // a `..` or a `/proc` entry, so the view is of where that leads.
    let dir = Scratch::new("raw-source-view");
    let real = std::fs::canonicalize(&*dir).unwrap();
    std::fs::create_dir(real.join("tree")).unwrap();
    std::os::unix::fs::symlink("tree", real.join("link")).unwrap();
    let through_proc = Path::new("/proc/self/root").join(real.strip_prefix("/").unwrap());
    for (source, leads) in [
        (real.join("link"), Some(real.join("tree"))),
        (real.join("tree/../tree"), Some(real.join("tree"))),
        (through_proc.join("tree"), Some(real.join("tree"))),
        (real.join("gone"), None),
    ] {
        for flags in [0x1000, 0x2000] {
            let raw = RawMount::new("/srv/x").source(&source).flags(flags);
            let cage = Cage::builder()
                .empty_rootfs()
                .command("/bin/sh")
                .raw_mount(raw)
                .build()
                .expect("a raw mount builds whatever its source");
            let view = host_views(&cage.plan.root, &cage.plan.ops).pop().unwrap();
            assert_eq!(view.named, source);
            assert_eq!(view.resolved, leads, "{source:?}");
        }
    }
}

#[test]
fn a_sandbox_s_views_of_the_host_are_its_root_and_what_it_binds() {
    let views = |builder: CageBuilder| {
        let cage = builder.build().expect("a valid sandbox configuration");
        host_views(&cage.plan.root, &cage.plan.ops)
            .into_iter()
            .map(|view| view.resolved.expect("every source is there"))
            .collect::<Vec<PathBuf>>()
    };
    let etc = std::fs::canonicalize("/etc").expect("the host has /etc");
    let plain = views(
        sh_in("/tmp")
            .bind_ro("/etc", "/srv/etc")
            .raw_mount(RawMount::new("/srv/dev").source("/dev").flags(0x1000))
            .raw_mount(RawMount::new("/srv/tmp").fstype("tmpfs")),
    );
    // The root first, then the managed `/dev`'s binds of the host's device
    // nodes, which are views like any other, and last the caller's binds, a
    // raw one among them, in the order declared. A raw tmpfs binds nothing.
    assert_eq!(
        plain.first(),
        Some(&std::fs::canonicalize("/tmp").expect("the host has /tmp"))
    );
    assert!(plain.ends_with(&[etc, PathBuf::from("/dev")]), "{plain:?}");
    let devices = |views: &[PathBuf]| views.iter().all(|view| view.starts_with("/dev"));
    assert!(devices(&plain[1..plain.len() - 2]), "{plain:?}");
    let host = views(Cage::builder().host_rootfs().command("/bin/sh"));
    assert_eq!(host.first(), Some(&PathBuf::from("/")));
    assert!(devices(&host[1..]), "{host:?}");
    // An empty root shows nothing of the host but what is bound into it.
    let empty = views(Cage::builder().empty_rootfs().command("/bin/sh"));
    assert!(devices(&empty), "{empty:?}");
}

/// A sandbox takes as many mounts, hides, paths made read-only and links of
/// its caller's as the bound, and refuses one more: the build and the launch
/// place each against those before it.
#[test]
fn a_sandbox_takes_at_most_the_bound_of_mounts() {
    let hides = |count: usize| {
        let named = (0..count).map(|at| Mount::Hide(Hide::new(format!("/nowhere/{at}"))));
        sh_in("/tmp").mounts(named)
    };
    hides(MAX_MOUNTS).build().expect("the bound itself builds");
    let err = hides(MAX_MOUNTS + 1).build().unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::TooManyMounts { count, max })
                if count == MAX_MOUNTS + 1 && max == MAX_MOUNTS
        ),
        "{err:?}"
    );
}
