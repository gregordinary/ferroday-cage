use super::*;
use crate::scratch::Scratch;

fn sh_in(rootfs: &str) -> CageBuilder {
    Cage::builder().rootfs(rootfs).command("/bin/sh")
}

#[test]
fn build_requires_a_rootfs() {
    let err = Cage::builder().command("/bin/sh").build().unwrap_err();
    assert!(matches!(err, Error::Config(ConfigError::RootfsMissing)));
}

#[test]
fn a_cage_without_a_command_builds_and_only_starts() {
    let cage = Cage::builder()
        .rootfs("/tmp")
        .build()
        .expect("a cage without a command builds");
    assert!(!cage.plan.runs_command);
    assert!(matches!(
        cage.spawn(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    assert!(matches!(
        cage.output(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    assert!(matches!(
        cage.spawn_pending(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    let shared = Cage::builder()
        .rootfs("/tmp")
        .pid_namespace(false)
        .build()
        .expect("a cage without a command builds");
    assert!(matches!(
        shared.start(),
        Err(Error::Config(ConfigError::StartWithoutPidNamespace))
    ));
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
    assert_eq!(cage.plan.env, [c"PATH=/sbin".to_owned()]);
}

#[test]
fn an_exact_environment_composes_no_base_underneath() {
    let cage = sh_in("/tmp").base_env(false).env("A", "b").build().unwrap();
    assert_eq!(cage.plan.env, [c"A=b".to_owned()]);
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
fn the_last_root_call_wins_among_all_three() {
    let empty = Cage::builder()
        .rootfs("/srv/rootfs")
        .overlay_rootfs("/srv/base", "/tmp/upper")
        .empty_rootfs();
    assert!(empty.get_empty_rootfs());
    assert!(empty.get_rootfs().is_none() && empty.get_overlay().is_none());

    let plain = empty.clone().rootfs("/srv/rootfs");
    assert!(!plain.get_empty_rootfs());
    let overlaid = empty.overlay_rootfs("/srv/base", "/tmp/upper");
    assert!(!overlaid.get_empty_rootfs());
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
fn a_symlink_at_or_above_resolv_conf_claims_it() {
    let host = Cage::builder().rootfs("/tmp").network(Network::Host);
    assert!(host.get_resolv_conf());
    for path in ["/etc/resolv.conf", "/etc"] {
        let linked = host.clone().symlink("/run/resolver", path);
        assert!(!linked.get_resolv_conf(), "{path}");
    }
    assert!(host.symlink("/run/x", "/etc/hosts").get_resolv_conf());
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
        (RootPlan::Bind(cloned), RootPlan::Bind(original)) if cloned == original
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
    // MS_NOSUID | MS_NODEV, for each tmpfs.
    for (at, data) in [
        ("/dev", "mode=0755"),
        ("/dev/shm", "mode=1777"),
        ("/tmp", "mode=1777"),
    ] {
        assert_eq!(
            fresh(at),
            crate::ResolvedMount::Tmpfs {
                target: PathBuf::from(at),
                flags: 0x6,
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
    let required: Vec<(String, bool)> = cage
        .plan
        .ops
        .iter()
        .filter_map(|op| match &op.action {
            MountAction::Hide { target, required } => {
                Some((target.to_string_lossy().into_owned(), *required))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        required,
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
fn a_capturing_launch_is_refused_against_a_directed_output_stream() {
    // Capture supplies a pipe, which is a destination; a plan naming one of
    // its own means the caller asked for two different things. Refused at
    // the launch rather than at build, because the same sandbox launches
    // without contradiction through an entry point that captures nothing —
    // and refused before anything is forked, which is what lets this assert
    // it without a rootfs to launch into.
    for builder in [
        sh_in("/tmp").stdout(Stdio::Null),
        sh_in("/tmp").stderr(Stdio::from_fd(open_null())),
    ] {
        let cage = builder.build().expect("the sandbox itself is valid");
        let err = cage.output().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Config(ConfigError::StreamAttachmentConflict { .. })
            ),
            "{err:?}",
        );
    }
}

#[test]
fn a_capturing_launch_is_indifferent_to_standard_input() {
    // Capture never touches standard input, so no disposition of it
    // contradicts a capturing launch. The launch below gets as far as
    // trying to build a sandbox over `/tmp`, which is exactly the point:
    // whatever it fails with, it is not the stream refusal.
    let cage = sh_in("/tmp")
        .stdin(Stdio::from_fd(open_null()))
        .build()
        .unwrap();
    assert!(!matches!(
        cage.output(),
        Err(Error::Config(ConfigError::StreamAttachmentConflict { .. })),
    ));
}

/// An owned descriptor for `/dev/null`, for the descriptor disposition.
fn open_null() -> OwnedFd {
    std::fs::File::open("/dev/null")
        .expect("/dev/null is openable")
        .into()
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

/// A mount hides its own target and what sits beneath it, aligned on whole
/// components, and every question of that shape reads the same answer: a
/// sibling sharing a prefix is not beneath it, at the managed
/// `resolv.conf` bind as at the placeholder bookkeeping.
#[test]
fn a_mount_covers_its_target_and_what_lies_beneath_it() {
    assert!(covers(c"etc", c"etc"));
    assert!(covers(c"etc", c"etc/resolv.conf"));
    assert!(!covers(c"et", c"etc/resolv.conf"));
    assert!(!covers(c"etc/resolv.conf", c"etc"));
    assert!(!covers(c"etc/resolv", c"etc/resolv.conf"));

    // A bind over a sibling whose name shares the prefix claims nothing,
    // and the managed bind stands.
    let sibling = Mount::Bind(Bind::new("/tmp", "/et"));
    assert!(!claims_resolv_conf(&sibling));
    assert!(claims_resolv_conf(&Mount::Bind(Bind::new("/tmp", "/etc"))));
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
        .id_mapper(FakeMapper)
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
        .id_mapper(FakeMapper)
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
            .id_mapper(FakeMapper)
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

/// A test delegate resolving whatever it is asked, recording nothing:
/// the subordinate form resolves to a fixed allocation-shaped map.
#[derive(Debug)]
pub(super) struct FakeMapper;

impl crate::IdMapper for FakeMapper {
    fn resolve(&self, request: &IdentityMap) -> Result<crate::ResolvedMap, crate::IdMapError> {
        let fixed = |own| {
            vec![
                crate::IdRange {
                    inside: 0,
                    outside: own,
                    count: 1,
                },
                crate::IdRange {
                    inside: 1,
                    outside: 100000,
                    count: 65536,
                },
            ]
        };
        Ok(match request {
            IdentityMap::Ranges { uid, gid, .. } => {
                crate::ResolvedMap::new(uid.clone(), gid.clone())
            }
            _ => crate::ResolvedMap::new(fixed(1000), fixed(1000)),
        })
    }

    fn apply(&self, _pid: u32, _map: &crate::ResolvedMap) -> Result<(), crate::IdMapError> {
        Ok(())
    }
}

fn subordinate_cage() -> CageBuilder {
    sh_in("/tmp")
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(FakeMapper)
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
    let err = sh_in("/tmp")
        .identity_map(IdentityMap::ranges(vec![], vec![]))
        .id_mapper(FakeMapper)
        .build()
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Config(ConfigError::IdentityMapInvalid { .. })
    ));
}

#[test]
fn an_unsatisfiable_range_request_is_a_config_error() {
    // Without a configured delegate, the bundled chain must refuse: the
    // direct mapper requires capabilities an unprivileged test run does
    // not hold. Skip silently when the test itself runs privileged.
    if crate::idmap::effective_capabilities().contains(rustix::thread::CapabilitySet::SETUID) {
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
            .id_mapper(FakeMapper)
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
        .id_mapper(FakeMapper)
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
fn a_presented_identity_parses_and_renders_its_two_forms() {
    for (text, presented) in [
        ("own", PresentedIdentity::Own),
        (
            "1000:100",
            PresentedIdentity::Ids {
                uid: 1000,
                gid: 100,
            },
        ),
        ("0:0", PresentedIdentity::Ids { uid: 0, gid: 0 }),
    ] {
        assert_eq!(text.parse::<PresentedIdentity>(), Ok(presented));
        assert_eq!(presented.to_string(), text);
    }
    for text in [
        "",
        "OWN",
        "1000",
        "1000:",
        ":1000",
        "1000:100:10",
        "-1:0",
        "a:b",
    ] {
        let err = text.parse::<PresentedIdentity>().unwrap_err();
        assert_eq!(err.text(), text);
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

/// What the file the plan places at `target` holds, if it places one.
fn placed_file(cage: &Cage, target: &str) -> Option<String> {
    cage.plan.ops.iter().find_map(|op| match &op.action {
        MountAction::File {
            target: at,
            contents,
        } if sandbox_path(at) == Path::new(target) => {
            Some(String::from_utf8_lossy(contents).into_owned())
        }
        _ => None,
    })
}

#[test]
fn named_nameservers_are_a_file_of_the_launchs_own_under_every_network() {
    let servers = [IpAddr::from([10, 0, 2, 3]), "fd00::3".parse().unwrap()];
    for network in [Network::Isolated, Network::Host, Network::None] {
        let cage = sh_in("/tmp")
            .network(network)
            .nameservers(servers)
            .build()
            .unwrap();
        assert_eq!(
            placed_file(&cage, "/etc/resolv.conf").as_deref(),
            Some("nameserver 10.0.2.3\nnameserver fd00::3\n"),
            "{network:?}",
        );
        // In place of the host's bind, not beside it.
        let host_bind = cage.plan.ops.iter().any(|op| {
                matches!(&op.action, MountAction::Bind { target, .. } if target.as_c_str() == RESOLV_CONF_TARGET)
            });
        assert!(!host_bind, "{network:?}");
        assert!(
            cage.resolved_inputs()
                .mounts
                .contains(&crate::ResolvedMount::File {
                    target: PathBuf::from("/etc/resolv.conf"),
                    contents: "nameserver 10.0.2.3\nnameserver fd00::3\n".to_string(),
                }),
            "the provenance record names the file and what it holds",
        );
    }
    // An empty list names none, and the host's bind stays the default.
    let none = sh_in("/tmp").nameservers([]).build().unwrap();
    assert_eq!(placed_file(&none, "/etc/resolv.conf"), None);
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

/// The same signal answers for the caller's own claim on the target, so a
/// consumer composing its own bind yields to exactly the mounts the
/// library's bind yields to.
#[test]
fn a_callers_claim_on_the_target_turns_the_resolv_conf_bind_off() {
    for claimed in [
        Cage::builder().bind_ro("/etc/hosts", "/etc/resolv.conf"),
        Cage::builder().bind_ro("/etc/hosts", "/etc/./resolv.conf"),
        Cage::builder().raw_mount(
            RawMount::new("/etc/resolv.conf")
                .source("/etc/hosts")
                .flags(0x1000), // MS_BIND
        ),
        // Any kind of mount at the target itself claims it.
        Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").fstype("tmpfs")),
        // A host tree over a directory above it: a bind, a raw bind, a move.
        Cage::builder().bind("/srv/etc", "/etc"),
        Cage::builder().bind_ro("/srv/etc", "/etc"),
        Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x1000)),
        Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x2000)),
    ] {
        assert!(!claimed.get_resolv_conf(), "{:?}", claimed.get_mounts());
    }

    for unclaimed in [
        Cage::builder(),
        Cage::builder().bind_ro("/etc/hosts", "/etc/hosts"),
        // A fresh filesystem above the target is the sandbox's own.
        Cage::builder().raw_mount(RawMount::new("/etc").fstype("tmpfs")),
        // A remount and a propagation change bring no mount at all.
        Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").flags(0x20)),
        Cage::builder().raw_mount(RawMount::new("/etc").flags(1 << 18)),
        // A target the build refuses names nothing.
        Cage::builder().bind_ro("/etc/hosts", "etc/resolv.conf"),
    ] {
        assert!(unclaimed.get_resolv_conf(), "{:?}", unclaimed.get_mounts());
    }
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

/// Marks the directory at `path` opaque, as an unprivileged overlay does,
/// or says why the filesystem cannot. The attribute is the overlay's own,
/// which `Rooted::is_opaque` reads.
fn mark_opaque(path: &Path, value: &[u8]) -> Result<(), Errno> {
    rustix::fs::setxattr(
        path,
        c"user.overlay.opaque",
        value,
        rustix::fs::XattrFlags::empty(),
    )
}

#[test]
fn the_merged_view_decides_what_an_overlay_root_already_ships() {
    // Three layers as overlayfs stacks them: the upper over a middle lower
    // over the base. The base ships `etc/x` in every case below; what the
    // layers above do to it decides whether the merged view shows it.
    let scratch = Scratch::new("merged-presence");
    let (upper, middle, base) = (
        scratch.join("upper"),
        scratch.join("middle"),
        scratch.join("base"),
    );
    let reset = || {
        for layer in [&upper, &middle, &base] {
            let _ = crate::provision::remove_tree(layer, &IdentityMap::Single, None);
            std::fs::create_dir_all(layer.join("etc")).unwrap();
        }
        std::fs::write(base.join("etc/x"), b"shipped").unwrap();
    };
    let presence = || {
        let layers: Vec<Option<Rooted>> = [&upper, &middle, &base]
            .into_iter()
            .map(|layer| Rooted::open(layer).ok())
            .collect();
        merged_presence(&layers, Path::new("etc/x"))
    };

    reset();
    assert_eq!(presence(), Presence::Present, "the base shows through");

    // A whiteout in the upper hides the base's entry. Creating the target
    // replaces it, which the removal has to undo, so it is told apart.
    reset();
    if !ferroday_cage_testkit::overlay::whiteout(&upper.join("etc/x")) {
        return;
    }
    assert_eq!(presence(), Presence::WhitedOut);

    // One in a lower hides it too, and stays where it is.
    reset();
    assert!(ferroday_cage_testkit::overlay::whiteout(
        &middle.join("etc/x")
    ));
    assert_eq!(presence(), Presence::Absent);

    // A whiteout, or a file, where a directory above the target would have
    // to be hides everything beneath it.
    reset();
    std::fs::remove_dir(upper.join("etc")).unwrap();
    assert!(ferroday_cage_testkit::overlay::whiteout(&upper.join("etc")));
    assert_eq!(presence(), Presence::Absent);
    reset();
    std::fs::remove_dir(middle.join("etc")).unwrap();
    std::fs::write(middle.join("etc"), b"").unwrap();
    assert_eq!(presence(), Presence::Absent);

    // An entry in a higher layer is what the merged view shows, whatever
    // the layers below it hold.
    reset();
    std::fs::write(upper.join("etc/x"), b"").unwrap();
    assert!(ferroday_cage_testkit::overlay::whiteout(
        &middle.join("etc/x")
    ));
    assert_eq!(presence(), Presence::Present);

    // A directory above the target marked opaque hides what the layers
    // below hold in it. The marker's other value names a directory holding
    // whiteouts of another kind, and is not opaque.
    reset();
    if let Err(errno) = mark_opaque(&middle.join("etc"), b"y") {
        ferroday_cage_testkit::require::OVERLAY
            .skip(format!("this filesystem cannot hold a user xattr: {errno}"));
        return;
    }
    assert_eq!(presence(), Presence::Absent);
    reset();
    mark_opaque(&middle.join("etc"), b"x").unwrap();
    assert_eq!(presence(), Presence::Present);

    // A symbolic link above the target, as a merged-usr layer carries one,
    // is resolved by the merged view across layers: the question passes to
    // the layers below, which carry the same link.
    reset();
    for layer in [&upper, &base] {
        std::fs::create_dir_all(layer.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", layer.join("lib")).unwrap();
    }
    crate::provision::remove_tree(&upper.join("usr"), &IdentityMap::Single, None).unwrap();
    std::fs::write(base.join("usr/lib/y"), b"").unwrap();
    let layers: Vec<Option<Rooted>> = [&upper, &middle, &base]
        .into_iter()
        .map(|layer| Rooted::open(layer).ok())
        .collect();
    assert_eq!(
        merged_presence(&layers, Path::new("lib/y")),
        Presence::Present
    );
    assert_eq!(
        merged_presence(&layers, Path::new("lib/z")),
        Presence::Absent
    );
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

/// A scratch tree holding a base lower with one file in it, and the base's
/// canonical path.
fn overlap_scratch(name: &str) -> (Scratch, PathBuf) {
    let scratch = Scratch::new(name);
    let base = scratch.join("base");
    std::fs::create_dir_all(base.join("etc")).unwrap();
    std::fs::write(base.join("etc/hostname"), b"base\n").unwrap();
    let canonical = std::fs::canonicalize(&base).unwrap();
    (scratch, canonical)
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

/// Paths compare by whole components, so a sibling whose name begins with a
/// lower's is disjoint from it.
#[test]
fn a_sibling_sharing_a_lowers_name_as_a_prefix_is_disjoint() {
    let (_scratch, base) = overlap_scratch("overlap-prefix");
    let mut sibling = base.clone().into_os_string();
    sibling.push("-upper");
    let sibling = PathBuf::from(sibling);
    check_layers_disjoint(
        std::slice::from_ref(&base),
        &sibling,
        &base.with_file_name(".base-upper.work"),
    )
    .expect("a sibling is disjoint");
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
    for created in ["root-up", ".root-up.work", "up", ".up.work", "a-up"] {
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

/// A directory that does not exist yet resolves to the path it will have
/// once its missing directories are created.
#[test]
fn a_missing_directory_resolves_to_where_it_will_be_created() {
    let scratch = Scratch::new("canonical-once-created");
    let root = std::fs::canonicalize(&*scratch).unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    for (dir, expected) in [
        (root.join("real"), root.join("real")),
        (root.join("link"), root.join("real")),
        (root.join("link/a/b"), root.join("real/a/b")),
        (root.join("a/b/../c"), root.join("a/c")),
        (root.join("a/../../x"), root.parent().unwrap().join("x")),
        (root.join("real/./a"), root.join("real/a")),
    ] {
        assert_eq!(canonical_once_created(&dir).unwrap(), expected, "{dir:?}");
    }
    // A relative path starts from the working directory, missing in whole.
    let missing = format!("fcage-missing-{}/a", crate::host::unique_hex());
    assert_eq!(
        canonical_once_created(Path::new(&missing)).unwrap(),
        std::fs::canonicalize(std::env::current_dir().unwrap())
            .unwrap()
            .join(&missing),
    );
    // A file where a directory belongs is reported, not walked past.
    std::fs::write(root.join("file"), b"").unwrap();
    assert!(canonical_once_created(&root.join("file/a")).is_err());
    assert!(!root.join("a").exists(), "nothing is created");
}

#[test]
fn a_target_created_over_a_whiteout_puts_the_whiteout_back() {
    // The build records a target whose name the upper had whited out, and
    // the teardown, once the launch's empty file is gone, recreates the
    // whiteout: the upper goes on recording the deletion it held.
    let scratch = Scratch::new("whiteout-restore");
    let (upper, base) = (scratch.join("upper"), scratch.join("base"));
    std::fs::create_dir_all(upper.join("etc")).unwrap();
    std::fs::create_dir_all(base.join("etc")).unwrap();
    std::fs::write(base.join("etc/shipped"), b"shipped").unwrap();
    if !ferroday_cage_testkit::overlay::whiteout(&upper.join("etc/shipped")) {
        return;
    }
    let mut lowering = Lowering::default();
    lowering
        .push_bind(&Bind::new("/etc/hostname", "/etc/shipped"))
        .unwrap();
    let lower = [base.clone()];
    let placeholders = created_file_targets(
        &lowering.ops,
        &RootLayers::Overlay {
            upper: &upper,
            lower: &lower,
        },
    );
    assert_eq!(placeholders.paths(), [Path::new("etc/shipped")]);
    assert_eq!(placeholders.whiteouts(), [Path::new("etc/shipped")]);

    // What the launch does: the target replaces the whiteout, and the
    // setup reports the file it created.
    std::fs::remove_file(upper.join("etc/shipped")).unwrap();
    std::fs::write(upper.join("etc/shipped"), b"").unwrap();
    let file = rustix::fs::lstat(upper.join("etc/shipped")).unwrap();
    let created = [crate::mechanism::CreatedTarget {
        op: lowering
            .ops
            .iter()
            .position(|op| op.create_file.is_some())
            .expect("the bind creates its target"),
        ino: file.st_ino,
    }];
    drop(crate::running::PlaceholderGuard::of(
        &placeholders,
        &lowering.ops,
        &created,
        None,
    ));
    let stat = rustix::fs::lstat(upper.join("etc/shipped")).expect("the name is taken");
    assert!(Rooted::is_whiteout(&stat), "the whiteout is back");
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
        [Path::new("absolute/entry")],
        "a target behind a root-internal absolute symlink is the launch's to create"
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

#[test]
fn a_process_count_limit_on_the_host_s_root_user_is_refused() {
    // The kernel lets a process whose real user is the host's root fork
    // past `RLIMIT_NPROC`, so a limit there would hold nothing.
    let limited = BTreeMap::from([(Resource::Processes, (Limit::of(64), Limit::of(64)))]);
    assert!(matches!(
        ensure_rlimits_hold(&limited, 0),
        Err(ConfigError::RlimitRootExempt {
            resource: Resource::Processes
        })
    ));
    assert!(ensure_rlimits_hold(&limited, 1000).is_ok());
    // An unlimited one asks for nothing, and other limits hold for root.
    let unlimited = BTreeMap::from([(Resource::Processes, (Limit::UNLIMITED, Limit::UNLIMITED))]);
    assert!(ensure_rlimits_hold(&unlimited, 0).is_ok());
    let files = BTreeMap::from([(Resource::OpenFiles, (Limit::of(64), Limit::of(64)))]);
    assert!(ensure_rlimits_hold(&files, 0).is_ok());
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
fn an_overlay_without_a_lower_names_what_is_missing() {
    // "no rootfs was provided" reads as an oversight to an author who
    // provided an overlay table and forgot its base layer.
    let err = Cage::builder()
        .overlay(Overlay::new().upper("/tmp/upper"))
        .command("/bin/sh")
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::OverlayLowerMissing)),
        "{err}"
    );
}

/// Resolves and creates one layer directory as an overlay build does,
/// keeping whatever it creates.
fn prepare_layer(layer: OverlayLayer, path: &Path) -> Result<PathBuf, Error> {
    let mut created = CreatedDirs::default();
    let at = layer_path(layer, path)?;
    created
        .create_all(&at.parent)
        .map_err(|err| overlay_unusable(layer, &at.parent, err))?;
    create_layer_dir(layer, &at, &mut created)?;
    created.keep();
    Ok(at.path())
}

#[test]
fn an_overlay_layer_directory_is_created_fresh_and_owned() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new("overlay-layer-dir");

    // A layer directory the library creates: made here, at the stated mode.
    // (The umask is not set here to prove the chmod that follows the
    // `mkdir`: it is process-global, and this suite runs its tests in
    // parallel threads, so narrowing it would reach every directory another
    // test created meanwhile.)
    let fresh = scratch.join("nested/fresh");
    let prepared = prepare_layer(OverlayLayer::Upper, &fresh).unwrap();
    assert_eq!(prepared, std::fs::canonicalize(&fresh).unwrap());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&fresh), OVERLAY_DIR_MODE);
    assert_eq!(
        mode(&scratch.join("nested")),
        crate::provision::PRIVATE_DIR_MODE,
        "a missing directory above the layer is made owner-only",
    );

    // Preparing it a second time adopts it: it is a directory this user
    // owns, which is exactly what the first call left. An adopted directory
    // keeps the mode its owner gave it — only a directory this created is
    // chmod-ed, so a caller reusing a layer of its own does not find the
    // mode changed underneath it.
    std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        prepare_layer(OverlayLayer::Upper, &fresh).unwrap(),
        prepared
    );
    assert_eq!(mode(&fresh), 0o700, "an adopted layer keeps its own mode");

    // A symbolic link at the path is refused rather than followed. Left
    // followed, `upperdir=` would name the destination and every write the
    // sandbox made would land there instead.
    let destination = scratch.join("elsewhere");
    std::fs::create_dir(&destination).unwrap();
    let planted = scratch.join("planted");
    std::os::unix::fs::symlink(&destination, &planted).unwrap();
    let err = prepare_layer(OverlayLayer::Upper, &planted).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::OverlayDirUnowned {
                layer: OverlayLayer::Upper,
                ..
            })
        ),
        "{err}"
    );

    // So is an entry that is not a directory at all.
    let file = scratch.join("file");
    std::fs::write(&file, b"").unwrap();
    let err = prepare_layer(OverlayLayer::Work, &file).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Config(ConfigError::OverlayDirUnowned {
                layer: OverlayLayer::Work,
                ..
            })
        ),
        "{err}"
    );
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
        Error::Config(ConfigError::OverlayTooManyLowers { count, max }) => {
            assert_eq!((count, max), (crate::mechanism::MAX_LOWERS + 1, 160));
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

#[test]
fn overriding_the_rootfs_clears_an_overlay() {
    // A consumer overriding an untrusted profile's rootfs must not be left
    // with the overlay that profile configured; the last root call wins.
    let builder = Cage::builder()
        .overlay_rootfs("/srv/base", "/tmp/upper")
        .rootfs("/srv/rootfs/alpine");
    assert_eq!(builder.overlay, None);
    assert_eq!(
        builder.rootfs.as_deref(),
        Some(Path::new("/srv/rootfs/alpine"))
    );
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

/// A request with two faults reports the one the sandbox's lowering checks
/// first: the environment, before the arguments and the resource limits.
/// A restriction checks its own in another order.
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
