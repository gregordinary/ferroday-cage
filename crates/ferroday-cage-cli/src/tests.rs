use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ferroday_cage::{DestinationRule, IdentityMap, SeccompRules};

use super::*;
use crate::args::fixture::{
    flags_stack, parse_args, parse_error, parse_run, rules_of, run_options, sysno,
};
use crate::exit::FAILED;
use crate::modes::Removal;

#[test]
fn every_userland_takes_a_plan_document_the_same_way() {
    // A plan replaces a resolution and a pin constrains one, and both are
    // documents a previous resolution wrote. Gentoo takes a plan; Debian
    // and Alpine take both, so a reproducible install is expressible at a
    // prompt for each of the three formats and not only from a program.
    for (userland, release) in [("debian", "trixie"), ("alpine", "v3.23")] {
        for document in ["plan", "pin"] {
            let flag = format!("--{userland}-{document}");
            let path = format!("/plans/{userland}.{document}");
            let options = run_options(&[
                "--rootfs",
                "/roots/r",
                &format!("--provision-{userland}"),
                release,
                &flag,
                &path,
            ]);
            let parsed = match (userland, document) {
                ("debian", "plan") => options.debian_plan,
                ("debian", _) => options.debian_pin,
                (_, "plan") => options.alpine_plan,
                _ => options.alpine_pin,
            };
            assert_eq!(parsed.as_deref(), Some(Path::new(&path)), "{flag}");
        }
    }

    // A plan is a resolution that already happened, so every flag that
    // shapes one is refused beside it, in each format alike, rather than
    // dropped or left to fail once the provisioner is built.
    for (provision, release, plan, shaping) in [
        (
            "--provision-debian",
            "trixie",
            "--debian-plan",
            &[
                ["--debian-include", "curl"],
                ["--debian-exclude", "curl"],
                ["--debian-base-priority", "important"],
                ["--debian-pin", "/plans/p"],
            ][..],
        ),
        (
            "--provision-alpine",
            "v3.23",
            "--alpine-plan",
            &[
                ["--alpine-include", "curl"],
                ["--alpine-exclude", "curl"],
                ["--alpine-pin", "/plans/p"],
            ],
        ),
        (
            "--provision-gentoo",
            "amd64",
            "--gentoo-plan",
            &[
                ["--gentoo-install", "dev-vcs/git"],
                ["--gentoo-prefer-use", "keyring"],
            ],
        ),
    ] {
        for [flag, value] in shaping {
            let mut args = vec!["--rootfs", "/roots/r", provision, release];
            if provision == "--provision-gentoo" {
                args.extend(["--gentoo-variant", "amd64-openrc"]);
            }
            args.extend([plan, "/plans/plan", flag, value]);
            let error = parse_error(&args);
            assert!(
                error.contains(plan) && error.contains(flag),
                "{plan} beside {flag}: {error}",
            );
        }
    }

    // And each belongs to its own provisioner, as the rest of its family
    // does.
    for flag in ["--debian-plan", "--debian-pin"] {
        let error = parse_error(&["--rootfs", "/roots/r", flag, "/plans/p"]);
        assert!(
            error.contains("require --provision-debian"),
            "{flag}: {error:?}",
        );
    }
    for flag in ["--alpine-plan", "--alpine-pin"] {
        let error = parse_error(&["--rootfs", "/roots/r", flag, "/plans/p"]);
        assert!(
            error.contains("require --provision-alpine"),
            "{flag}: {error:?}",
        );
    }
}

#[test]
fn an_overlay_repository_is_spelled_by_naming_no_components() {
    // postmarketOS's layout, which is the whole of what the flag has to
    // express that the Debian one does not.
    let options = run_options(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-repository",
        "release=v26.06 mirror=http://mirror.invalid/pmos keys=postmarketos",
    ]);
    let [overlay] = &options.alpine_repositories[..] else {
        panic!(
            "one repository was given: {:?}",
            options.alpine_repositories
        );
    };
    assert_eq!(overlay.release, "v26.06");
    assert_eq!(
        overlay.mirror.as_deref(),
        Some("http://mirror.invalid/pmos")
    );
    assert!(overlay.fallbacks.is_empty());
    assert!(overlay.components.is_empty(), "the shallower layout");
    assert_eq!(overlay.keys, AlpineKeys::PostmarketOs);
}

#[test]
fn a_repository_without_keys_is_refused_where_it_is_written() {
    // An additional repository has no default trust anchor, so the refusal
    // belongs at the flag rather than at the first signature it cannot
    // check.
    let error = parse_error(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-repository",
        "release=v26.06 mirror=http://mirror.invalid/pmos",
    ]);
    assert!(error.contains("keys="), "{error}");

    let error = parse_error(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-repository",
        "release=v26.06 mirror=http://mirror.invalid/pmos keys=alpine suite=trixie",
    ]);
    assert!(
        error.contains("suite"),
        "an unknown field is named: {error}"
    );
}

#[test]
fn the_provisioners_are_mutually_exclusive_and_need_a_destination() {
    // One rootfs is provisioned one way. Every flag the refusal enumerates
    // is exercised, so a provisioner added to the list without being added
    // to the check fails here rather than in a caller's hands.
    let error = parse_error(&[
        "--rootfs",
        "/roots/mixed",
        "--provision-debian",
        "trixie",
        "--provision-alpine",
        "v3.23",
    ]);
    assert!(
        error.contains("--provision-debian and --provision-alpine"),
        "{error}",
    );
    let error = parse_error(&[
        "--rootfs",
        "/roots/mixed",
        "--provision-tar",
        "rootfs.tar",
        "--provision-gentoo",
        "amd64",
    ]);
    assert!(
        error.contains("--provision-tar and --provision-gentoo"),
        "{error}",
    );

    // And each of them names the destination it writes to. Alone, that is
    // the general refusal every command line without somewhere to run
    // meets; alongside a profile, which does say where the launch runs, it
    // is the provisioner's own -- and for the Gentoo one that refusal is
    // what makes the variant refusal reachable only where a destination was
    // named.
    for provisioner in [
        ["--provision-tar", "rootfs.tar"],
        ["--provision-debian", "trixie"],
        ["--provision-alpine", "v3.23"],
        ["--provision-gentoo", "amd64"],
    ] {
        let error = parse_error(&provisioner);
        assert!(error.contains("--rootfs"), "{provisioner:?}: {error}");

        let error = parse_error(&[
            "--profile",
            "/etc/fcage/profile.toml",
            provisioner[0],
            provisioner[1],
        ]);
        assert_eq!(
            error,
            format!(
                "{} requires --rootfs to name the destination",
                provisioner[0]
            ),
        );
    }
}

#[test]
fn the_sandbox_is_tied_to_fcage_unless_the_run_says_otherwise() {
    // fcage waits for the command and exits with it, so a sandbox that
    // outlived the process is never what was meant: a SIGTERM to fcage —
    // `timeout(1)` is the everyday source — would otherwise orphan it.
    //
    // The parse records only what the command line said, so that a profile
    // can be the thing that answers; the default is applied where the
    // profile is known.
    let options = parse_run(&["--rootfs", "/srv/alpine", "/bin/true"]).expect("it parses");
    assert_eq!(options.stop_with_caller, None);
    assert!(stop_with_caller(options.stop_with_caller, None));
    let options = parse_run(&[
        "--rootfs",
        "/srv/alpine",
        "--no-stop-with-caller",
        "/bin/true",
    ])
    .expect("it parses");
    assert_eq!(options.stop_with_caller, Some(false));
    assert!(!stop_with_caller(options.stop_with_caller, None));
}

#[test]
fn a_listing_whose_reader_stops_early_ends_quietly() {
    // Rust ignores SIGPIPE, so a write to a closed pipe returns EPIPE
    // rather than killing the process, and `println!` panics on it: exit
    // 101 and a panic message where a shell expects 141 and silence.
    // `fcage --gentoo-packages amd64 | head` is the everyday case.
    assert_eq!(
        output::stdout_status("a listing", Err(std::io::ErrorKind::BrokenPipe.into())),
        141,
    );
    // Any other write failure is a real one and says so.
    assert_eq!(
        output::stdout_status("a listing", Err(std::io::ErrorKind::StorageFull.into())),
        125,
    );
    assert_eq!(output::stdout_status("a listing", Ok(())), 0);
}

#[test]
fn a_provisioning_run_whose_progress_reader_has_gone_stops() {
    use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

    // The reader goes first, so the first line of progress finds the pipe
    // closed, as a `2>&1 | head` does once `head` has its lines. A process
    // another test starts meanwhile holds a copy of the read end until it
    // execs, which the wait outlasts.
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    assert!(
        ferroday_cage_testkit::fd::readerless_by(&writer, deadline),
        "the reader has gone",
    );
    let mut progress = Progress::new(writer);
    assert!(!progress.cancelled(), "nothing has been written yet");
    progress.progress(DebianEvent::Resolving);
    assert!(
        progress.cancelled(),
        "a run whose progress nobody reads goes on to the end",
    );

    // A reader still there sees the progress, and the run goes on.
    let (mut reader, writer) = std::io::pipe().expect("a pipe");
    let mut progress = Progress::new(writer);
    progress.progress(DebianEvent::Resolving);
    assert!(!progress.cancelled());
    drop(progress);
    let mut seen = String::new();
    std::io::Read::read_to_string(&mut reader, &mut seen).expect("the line arrives");
    assert_eq!(seen, "fcage: resolving the package set\n");
}

#[test]
fn a_provisioning_run_with_an_event_stream_writes_its_progress_there() {
    use ferroday_cage::provision::Stream;
    use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

    let kept = output::tests::Kept::default();
    // Standard error's stand-in, which must stay empty.
    let (mut reader, writer) = std::io::pipe().expect("a pipe");
    let mut progress = Progress::new(writer);
    progress.events = Some(Arc::new(output::EventStream::new(kept.clone())));
    progress.progress(DebianEvent::Resolving);
    progress
        .output(Stream::Stderr, b"dpkg: \xff not text\n")
        .expect("the stream takes it");
    drop(progress);
    let mut said = String::new();
    std::io::Read::read_to_string(&mut reader, &mut said).expect("the pipe closes");
    assert_eq!(said, "", "nothing goes to standard error");

    let lines: Vec<serde_json::Value> = kept
        .text()
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON"))
        .collect();
    assert_eq!(
        lines,
        [
            serde_json::json!({
                "event": "provision",
                "report": "progress",
                "text": "fcage: resolving the package set",
            }),
            serde_json::json!({
                "event": "provision",
                "report": "output",
                "stream": "stderr",
                "output": {"base64": "ZHBrZzog/yBub3QgdGV4dAo="},
            }),
        ]
    );
}

#[test]
fn a_profiles_caller_tie_is_reachable_through_fcage() {
    // A default is not a setting. Seeding the option with fcage's own made
    // every run state the tie, so a profile's `stop-with-caller = false`
    // was overridden by a value its author never wrote and the documented
    // key could not be reached through fcage at all.
    assert!(!stop_with_caller(None, Some(false)));
    // A flag still wins over the profile, in both directions.
    assert!(!stop_with_caller(Some(false), Some(true)));
    assert!(stop_with_caller(Some(true), Some(false)));

    // The builder holds whether the profile stated the tie, which is what
    // tells "the profile said so" from "nothing said".
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-tie");
    let stated = dir.join("stated.toml");
    std::fs::write(
        &stated,
        "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\nstop-with-caller = false\n",
    )
    .expect("the profile is written");
    let loaded = load_profile(&stated, false).expect("the profile loads");
    assert_eq!(loaded.builder.get_stop_with_caller(), Some(false));

    let silent = dir.join("silent.toml");
    std::fs::write(&silent, "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n")
        .expect("the profile is written");
    let loaded = load_profile(&silent, false).expect("the profile loads");
    assert_eq!(loaded.builder.get_stop_with_caller(), None);
}

#[test]
fn a_restricted_profile_cannot_untie_the_sandbox_from_fcage() {
    // How long the command a restricted profile confines may outlive fcage
    // is the caller's to decide: `timeout 60 fcage --restricted-profile`
    // must bound the command, whatever the profile states.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-tie");
    let profile = dir.join("untied.toml");
    std::fs::write(
        &profile,
        "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\nstop-with-caller = false\n",
    )
    .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    let tie = |args: &[&str]| {
        Launch::prepare(*run_options(args))
            .unwrap_or_else(|_| panic!("{args:?} composes"))
            .builder
            .get_stop_with_caller()
    };
    assert_eq!(tie(&["--restricted-profile", profile]), Some(true));
    // The caller can untie it, and a trusted profile can.
    assert_eq!(
        tie(&["--restricted-profile", profile, "--no-stop-with-caller"]),
        Some(false)
    );
    assert_eq!(tie(&["--profile", profile]), Some(false));
}

#[test]
fn a_command_on_the_command_line_replaces_the_profiles_as_a_unit() {
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-command");
    let profile = dir.join("profile.toml");
    std::fs::write(
        &profile,
        "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"exit 3\"]\n",
    )
    .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    let prepared = |args: &[&str]| {
        Launch::prepare(*run_options(args)).unwrap_or_else(|_| panic!("{args:?} composes"))
    };
    // The profile's own command keeps its arguments.
    let launch = prepared(&["--profile", profile]);
    assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/sh")));
    assert_eq!(launch.builder.get_args(), ["-c", "exit 3"]);
    // One on the command line takes none of them.
    let launch = prepared(&["--profile", profile, "/bin/echo", "hello"]);
    assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/echo")));
    assert_eq!(launch.builder.get_args(), ["hello"]);
    let launch = prepared(&["--profile", profile, "/bin/true"]);
    assert!(launch.builder.get_args().is_empty());
}

#[test]
fn a_profile_s_netstack_table_configures_the_stack_netstack_attaches() {
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-netstack");
    let profile = dir.join("profile.toml");
    std::fs::write(
        &profile,
        "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n\n\
             [netstack]\nipv6 = false\nmtu = 1400\nhost-loopback = true\n\
             allow = [\"example.com:443\"]\n\n\
             [[netstack.publish]]\nhost = \"127.0.0.1:0\"\nguest-port = 80\n",
    )
    .expect("the profile is written");
    let loaded = load_profile(&profile, false).expect("the profile loads");
    let table = loaded.stack.expect("the profile configures a stack");
    assert_eq!(table.get_allow(), ["example.com:443".parse().unwrap()]);

    // The flags compose with the table as with the rest of a profile: the
    // lists extend it, the counterparts turn its toggles either way, and a
    // value replaces its value.
    let options = parse_run(&[
        "--profile",
        "/p.toml",
        "--netstack",
        "--netstack-allow",
        "pypi.org:443",
        "--netstack-publish",
        "8080",
        "8080",
        "--netstack-ipv6",
        "--netstack-no-host-loopback",
        "--netstack-mtu",
        "1300",
        "/bin/true",
    ])
    .expect("a valid command line");
    let composed = netstack_builder(&options, table.clone());
    assert_eq!(
        composed.get_allow(),
        [
            "example.com:443".parse::<DestinationRule>().unwrap(),
            "pypi.org:443".parse().unwrap(),
        ]
    );
    assert_eq!(
        composed.get_publications().collect::<Vec<_>>(),
        [
            ("127.0.0.1:0".parse().unwrap(), 80),
            ("127.0.0.1:8080".parse().unwrap(), 8080),
        ]
    );
    assert!(composed.get_ipv6());
    assert!(!composed.get_host_loopback());
    assert_eq!(composed.get_mtu(), 1300);
    // A flag that says nothing of a setting leaves the table's.
    let quiet = parse_run(&["--profile", "/p.toml", "--netstack", "/bin/true"])
        .expect("a valid command line");
    let kept = netstack_builder(&quiet, table);
    assert!(!kept.get_ipv6() && kept.get_host_loopback());
    assert_eq!(kept.get_mtu(), 1400);

    // A launch attaches the stack the table configures, writes the
    // refusals its rules make, and knows its publications, to say which
    // port the kernel chose.
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    let prepared = |args: &[&str]| {
        Launch::prepare(*run_options(args)).unwrap_or_else(|_| panic!("{args:?} composes"))
    };
    let launch = prepared(&["--profile", profile, "--netstack"]);
    assert!(launch.stack.is_some());
    assert_eq!(launch.shown, Some(netstack::Shown::Refusals));
    assert_eq!(
        launch.publications,
        [("127.0.0.1:0".parse::<SocketAddr>().unwrap(), 80)]
    );
    // Without --netstack the table configures nothing that is attached.
    let launch = prepared(&["--profile", profile]);
    assert!(launch.stack.is_none());
    assert!(launch.publications.is_empty());
}

#[test]
fn each_netstack_toggle_turns_a_profile_s_setting_either_way() {
    let compose = |base: NetStackBuilder, flags: &[&str]| {
        let line: Vec<&str> = ["--rootfs", "/r", "--netstack"]
            .iter()
            .chain(flags)
            .chain(&["/bin/true"])
            .copied()
            .collect();
        netstack_builder(&parse_run(&line).expect("a valid command line"), base)
    };
    let off = || {
        NetStack::builder()
            .ipv4(false)
            .ipv6(false)
            .nameserver(false)
    };
    let on = compose(
        off(),
        &[
            "--netstack-ipv4",
            "--netstack-ipv6",
            "--netstack-nameserver",
        ],
    );
    assert!(on.get_ipv4() && on.get_ipv6() && on.get_nameserver());
    let mapped = NetStack::builder().host_loopback(true);
    assert!(!compose(mapped, &["--netstack-no-host-loopback"]).get_host_loopback());
    // The last of a pair is the one that holds, as for every toggle.
    let last = compose(
        NetStack::builder(),
        &["--netstack-no-nameserver", "--netstack-nameserver"],
    );
    assert!(last.get_nameserver());
    let last = compose(
        NetStack::builder(),
        &["--netstack-ipv4", "--netstack-no-ipv4"],
    );
    assert!(!last.get_ipv4());
}

#[test]
fn a_json_profile_says_only_what_a_toml_one_can() {
    // A key stated twice, a null, and an integer past i64 each have no
    // TOML spelling, and are refused rather than read one way or another.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-json-profile-refusals");
    let profile = dir.join("profile.json");
    for (document, refused) in [
        (
            r#"{"rootfs": "/tmp", "rootfs": "/srv"}"#,
            "duplicate key: `rootfs`",
        ),
        (
            r#"{"rootfs": "/tmp", "netstack": {"mtu": 1400, "mtu": 1500}}"#,
            "duplicate key: `mtu`",
        ),
        (r#"{"rootfs": null}"#, "null"),
        (
            r#"{"rootfs": "/tmp", "rlimit": {"open-files": 18446744073709551615}}"#,
            "too large",
        ),
        (r#"{"rootfs": "/tmp",}"#, "trailing comma"),
    ] {
        std::fs::write(&profile, document).expect("the profile is written");
        let Err(error) = load_profile(&profile, false) else {
            panic!("{document} loaded");
        };
        assert!(error.contains("as JSON"), "{error}");
        assert!(error.contains(refused), "{document}: {error}");
    }

    // The stack's settings are named as JSON names them.
    std::fs::write(
        &profile,
        r#"{"rootfs": "/tmp", "netstack": {"gateway": "10.0.2.1"}}"#,
    )
    .expect("the profile is written");
    let Err(error) = load_profile(&profile, false) else {
        panic!("an unknown stack setting loaded");
    };
    assert!(error.contains("in its \"netstack\" member"), "{error}");
    assert!(error.contains("gateway"), "{error}");
    std::fs::write(&profile, r#"{"rootfs": "/tmp", "netstack": {}}"#)
        .expect("the profile is written");
    let Err(error) = load_profile(&profile, true) else {
        panic!("--restricted-profile accepted a stack");
    };
    assert!(error.contains("\"netstack\" member is refused"), "{error}");

    // And a JSON profile reaches the launch as its TOML twin does.
    std::fs::write(
        &profile,
        r#"{"rootfs": "/tmp", "command": "/bin/sh", "args": ["-c", "exit 3"],
                "netstack": {"allow": ["example.com:443"]}}"#,
    )
    .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    let launch = Launch::prepare(*run_options(&["--profile", profile, "--netstack"]))
        .unwrap_or_else(|_| panic!("the JSON profile composes"));
    assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/sh")));
    assert_eq!(launch.builder.get_args(), ["-c", "exit 3"]);
    assert!(launch.stack.is_some());
}

#[test]
fn remove_rootfs_takes_a_destination_in_either_form() {
    for args in [
        ["--remove-rootfs", "/var/lib/roots/trixie"].as_slice(),
        ["--remove-rootfs=/var/lib/roots/trixie"].as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove { dest, map, removal } => {
                assert_eq!(dest, PathBuf::from("/var/lib/roots/trixie"));
                assert_eq!(
                    map,
                    IdentityMap::Subordinate,
                    "the default is the map a bundled-delegate sandbox writes under"
                );
                assert_eq!(
                    removal,
                    Removal::Rootfs { remove_lock: true },
                    "the default takes the lock with the tree, as the library's own does"
                );
            }
            _ => panic!("expected a removal for {args:?}"),
        }
    }
}

#[test]
fn keep_lock_spares_the_sibling_the_caller_never_named() {
    // `<dest>.lock` is the file provisioning wrote beside a published
    // rootfs, so a removal takes it by default. Where `dest` merely holds
    // such trees it is an unrelated path, and deleting it is a deletion
    // outside what the command line named -- silent, and not undoable.
    for args in [
        ["--remove-rootfs", "/roots/cache", "--keep-lock"].as_slice(),
        ["--keep-lock", "--remove-rootfs", "/roots/cache"].as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove { removal, .. } => assert_eq!(
                removal,
                Removal::Rootfs { remove_lock: false },
                "--keep-lock should leave the sibling for {args:?}"
            ),
            _ => panic!("expected a removal for {args:?}"),
        }
    }
}

#[test]
fn remove_overlay_upper_takes_an_upper_in_either_form() {
    for args in [
        ["--remove-overlay-upper", "/var/cache/run-42"].as_slice(),
        ["--remove-overlay-upper=/var/cache/run-42"].as_slice(),
        [
            "--identity-map",
            "single",
            "--remove-overlay-upper",
            "/var/cache/run-42",
        ]
        .as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove { dest, removal, .. } => {
                assert_eq!(dest, PathBuf::from("/var/cache/run-42"));
                assert_eq!(removal, Removal::OverlayUpper, "{args:?}");
            }
            _ => panic!("expected a removal for {args:?}"),
        }
    }
    match parse_args(&["--remove-overlay-upper", "/up", "--identity-map=single"])
        .expect("the removal should parse")
    {
        Invocation::Remove { map, .. } => assert_eq!(map, IdentityMap::Single),
        _ => panic!("expected a removal"),
    }
}

#[test]
fn remove_overlay_upper_takes_the_work_directory_beside_the_upper() {
    // The library keeps an overlay's work directory as a hidden sibling of
    // the upper, and this removal is how a caller at a shell prompt takes
    // both. A tree the calling user owns needs no map to be entered.
    let base = ferroday_cage_testkit::scratch::scratch_dir("fcage-remove-overlay-upper");
    let upper = base.join("run-42");
    let work = base.join(".run-42.work");
    std::fs::create_dir_all(upper.join("etc")).expect("the upper is laid out");
    std::fs::write(upper.join("etc/hostname"), b"run-42\n").expect("a file in the upper");
    std::fs::create_dir_all(work.join("work")).expect("the work directory is laid out");
    std::fs::write(base.join("run-42.lock"), b"").expect("a lock beside the upper");

    let code = remove_tree(&upper, IdentityMap::Single, Removal::OverlayUpper);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(!upper.exists(), "the upper is removed");
    assert!(!work.exists(), "the work directory goes with it");
    assert!(
        base.join("run-42.lock").exists(),
        "a lock beside an upper is not the removal's to take"
    );
    // Removing what is no longer there succeeds, so the call is repeatable.
    let code = remove_tree(&upper, IdentityMap::Single, Removal::OverlayUpper);
    assert_eq!(code, ExitCode::SUCCESS);
}

#[test]
fn a_launch_is_checked_before_its_root_is_provisioned() {
    // A typo in a profile, a stack configuration the stack refuses, or a
    // command no build would run, is reported before a provisioner spends
    // minutes on a root the launch then cannot use, and the root is not
    // provisioned at all.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-checked-first");
    let tarball = dir.join("root.tar");
    std::fs::write(
        &tarball,
        ferroday_cage_testkit::tar::Tar::new()
            .dir("etc", 0o755)
            .file("etc/hostname", 0o644, b"root\n")
            .finish(),
    )
    .expect("the tarball is written");
    let profile = dir.join("typo.toml");
    std::fs::write(&profile, "rootfs = \"/tmp\"\nnot-a-key = 1\n").expect("the profile is written");
    let path = |path: &Path| path.to_str().expect("a UTF-8 scratch path").to_string();
    for (case, extra, command) in [
        (
            "profile",
            vec!["--profile".to_string(), path(&profile)],
            "/bin/true",
        ),
        (
            "stack",
            vec![
                "--netstack".to_string(),
                "--netstack-no-ipv4".to_string(),
                "--netstack-no-ipv6".to_string(),
            ],
            "/bin/true",
        ),
        ("relative command", Vec::new(), "bin/true"),
        (
            "unsearchable name",
            vec!["--path-lookup".to_string(), "--no-base-env".to_string()],
            "true",
        ),
    ] {
        let rootfs = dir.join(case);
        let mut args = vec![
            "--rootfs".to_string(),
            path(&rootfs),
            "--provision-tar".to_string(),
            path(&tarball),
        ];
        args.extend(extra);
        args.push(command.to_string());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(run(*run_options(&args)), ExitCode::from(FAILED), "{case}");
        assert!(
            !rootfs.exists(),
            "{case}: the root was provisioned for a launch that was refused",
        );
    }
}

#[test]
fn the_host_term_passes_only_beneath_the_base_environment() {
    let term = || Some(OsString::from("xterm-256color"));
    assert_eq!(passed_term(true, false, term()), term());
    // A profile's or --setenv's own TERM wins.
    assert_eq!(passed_term(true, true, term()), None);
    // --no-base-env asks for exactly the variables the run names, so a
    // hermetic run does not vary with the caller's terminal.
    assert_eq!(passed_term(false, false, term()), None);
    assert_eq!(passed_term(true, false, None), None);
}

#[test]
fn an_https_mirror_is_refused_where_it_is_written() {
    // The library's own client cannot fetch one, and its refusal names a
    // setting fcage has no flag for, so the mistake is caught as written.
    let https = "https://deb.debian.org/debian";
    let launch = |args: &[&str]| {
        let mut all = vec!["--rootfs", "/roots/r"];
        all.extend_from_slice(args);
        parse_error(&all)
    };
    for error in [
        launch(&["--provision-debian", "trixie", "--debian-mirror", https]),
        launch(&[
            "--provision-debian",
            "trixie",
            "--debian-mirror-fallback",
            https,
        ]),
        launch(&[
            "--provision-debian",
            "trixie",
            "--debian-repository",
            &format!("suite=trixie mirror={https}"),
        ]),
        launch(&[
            "--provision-debian",
            "trixie",
            "--debian-repository",
            &format!("suite=trixie mirror=http://a mirror-fallback={https}"),
        ]),
        launch(&["--provision-alpine", "v3.23", "--alpine-mirror", https]),
        launch(&[
            "--provision-alpine",
            "v3.23",
            "--alpine-mirror-fallback",
            https,
        ]),
        launch(&[
            "--provision-alpine",
            "v3.23",
            "--alpine-repository",
            &format!("release=v3.23 mirror={https} keys=alpine"),
        ]),
        launch(&[
            "--provision-gentoo",
            "amd64",
            "--gentoo-variant",
            "amd64-openrc",
            "--gentoo-mirror",
            "HTTPS://distfiles.gentoo.org",
        ]),
        parse_error(&["--gentoo-variants", "amd64", "--gentoo-mirror", https]),
        parse_error(&[
            "--gentoo-packages",
            "amd64",
            "--gentoo-mirror-fallback",
            https,
        ]),
    ] {
        assert!(error.contains("https:// mirror"), "{error}");
    }
    // Plain HTTP and a local copy are what fcage fetches.
    assert!(
        parse_args(&[
            "--rootfs",
            "/roots/r",
            "--provision-debian",
            "trixie",
            "--debian-mirror",
            "http://deb.debian.org/debian",
            "--debian-mirror-fallback",
            "file:///srv/mirror/debian",
        ])
        .is_ok()
    );
}

#[test]
fn a_removal_names_a_tree_of_its_own() {
    // An empty value is an unset variable, refused as a usage error before
    // the removal runs.
    for args in [
        &["--remove-rootfs="][..],
        &["--remove-rootfs", ""],
        &["--remove-overlay-upper="],
        &["--remove-overlay-upper", ""],
    ] {
        let error = parse_error(args);
        assert!(error.contains("empty value"), "{args:?}: {error}");
    }
    // A path with no final component names no tree beside its parent.
    for dest in [".", "..", "/", "a/..", "./"] {
        let error = parse_error(&["--remove-rootfs", dest]);
        assert!(error.contains("no directory of its own"), "{dest}: {error}");
    }
    // A trailing `/.` still names the directory before it.
    assert!(parse_args(&["--remove-rootfs", "roots/a/."]).is_ok());
    // The library refuses the same values before it touches anything,
    // which is what makes asking it here harmless; the parse only reports
    // them earlier.
    for dest in ["", ".", "..", "/", "a/..", "./"] {
        assert!(
            matches!(
                ferroday_cage::provision::Remove::new(dest).run(),
                Err(ProvisionError::RemoveDestInvalid { .. })
            ),
            "{dest:?}"
        );
    }
    // A listing of what a root has installed refuses the empty value the
    // same way.
    let error = parse_error(&["--gentoo-installed="]);
    assert!(error.contains("empty value"), "{error}");
}

#[test]
fn a_source_date_epoch_before_1970_is_a_usage_error() {
    // The bootstraps refuse a negative date when they are built, which made
    // a mistyped flag a bootstrap that could not be built, exit 125. A
    // ceiling for --clamp-mtime stays a plain instant.
    for (provisioner, flag) in [
        ("--provision-debian", "--debian-source-date-epoch"),
        ("--provision-alpine", "--alpine-source-date-epoch"),
    ] {
        let error = parse_error(&["--rootfs", "/roots/r", provisioner, "x", flag, "-1"]);
        assert!(error.contains(flag) && error.contains("1970"), "{error}");
        let joined = format!("{flag}=0");
        assert!(parse_args(&["--rootfs", "/roots/r", provisioner, "x", &joined]).is_ok());
    }
}

#[test]
fn a_launch_beside_a_profile_keeps_its_seccomp_list_under_an_errno() {
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-seccomp");
    let profile = dir.join("strict.toml");
    std::fs::write(
        &profile,
        "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n\n\
             [hardening.seccomp]\nallow = [\"read\", \"write\", \"execve\"]\n",
    )
    .expect("the profile is written");
    let options = run_options(&[
        "--profile",
        profile.to_str().expect("a UTF-8 scratch path"),
        "--seccomp-errno",
        "clone3=ENOSYS",
    ]);
    let launch = Launch::prepare(*options).unwrap_or_else(|_| panic!("the launch composes"));
    let joined = launch.builder.get_seccomp().cloned();
    assert_eq!(
        rules_of(joined),
        format!(
            "{:?}",
            SeccompRules::allowing([sysno("read"), sysno("write"), sysno("execve")])
                .errno_for(sysno("clone3"), 38)
        ),
    );
}

#[test]
fn netstack_flags_flow_through_parse() {
    let options = parse_run(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-cidr",
        "192.168.5.0/24",
        "--netstack-mtu",
        "1400",
        "--netstack-host-loopback",
        "--netstack-host-port",
        "5432",
        "--netstack-host-port",
        "6379",
        "--netstack-publish",
        "8080",
        "80",
        "--netstack-publish",
        "[::1]:8443",
        "443",
        "/bin/true",
    ])
    .expect("a valid command line");
    assert!(options.netstack);
    assert_eq!(
        options.netstack_cidr,
        Some((Ipv4Addr::new(192, 168, 5, 0), 24))
    );
    assert_eq!(options.netstack_mtu, Some(1400));
    assert_eq!(options.netstack_host_loopback, Some(true));
    assert_eq!(options.netstack_host_ports, [5432, 6379]);
    assert_eq!(
        options.netstack_publish,
        [
            ("127.0.0.1:8080".parse().unwrap(), 80),
            ("[::1]:8443".parse().unwrap(), 443),
        ],
    );
    flags_stack(&options).expect("the settings compose a stack");
}

#[test]
fn a_stack_or_a_forward_is_refused_where_the_network_is_denied() {
    // Attached to a sandbox denied the network, the stack would give it
    // one, carrying whatever no rule refuses.
    let err = parse_error(&["--rootfs", "/r", "--deny-net", "--netstack", "/bin/true"]);
    assert!(
        err.contains("--netstack cannot be used with --deny-net"),
        "{err}"
    );
    // A profile denies it as surely as the flag does.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-denied-network");
    let profile = dir.join("none.toml");
    std::fs::write(&profile, "rootfs = \"/tmp\"\nnetwork = \"none\"\n")
        .expect("the profile is written");
    let profile = profile.to_str().expect("a UTF-8 scratch path");
    let prepared = |args: &[&str]| Launch::prepare(*run_options(args)).is_ok();
    assert!(prepared(&["--profile", profile, "/bin/true"]));
    assert!(!prepared(&[
        "--profile",
        profile,
        "--netstack",
        "/bin/true"
    ]));
    assert!(!prepared(&[
        "--profile",
        profile,
        "--forward-loopback",
        "80",
        "/run/s.sock",
        "/bin/true"
    ]));
    // The command line's network is the one the launch has.
    assert!(prepared(&[
        "--profile",
        profile,
        "--isolate-net",
        "--netstack",
        "/bin/true"
    ]));
}

#[test]
fn every_netstack_setting_the_library_offers_has_a_flag_that_reaches_it() {
    // The stack the flags describe is composed by `netstack_builder`, so
    // reading its settings back is what proves a flag reaches the builder
    // rather than only reaching `Options`.
    let options = parse_run(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-cidr",
        "192.168.5.0/24",
        "--netstack-cidr6",
        "fd11:2233::/64",
        "--netstack-no-ipv6",
        "--netstack-interface",
        "eth9",
        "--netstack-mtu",
        "1400",
        "/bin/true",
    ])
    .expect("a valid command line");
    assert_eq!(
        options.netstack_cidr6,
        Some(("fd11:2233::".parse::<Ipv6Addr>().unwrap(), 64))
    );
    let composed = netstack_builder(&options, NetStack::builder());
    assert_eq!(
        composed.get_ipv4_cidr(),
        (Ipv4Addr::new(192, 168, 5, 0), 24)
    );
    assert_eq!(
        composed.get_ipv6_cidr(),
        ("fd11:2233::".parse::<Ipv6Addr>().unwrap(), 64)
    );
    assert!(composed.get_ipv4());
    assert!(!composed.get_ipv6());
    assert_eq!(composed.get_interface(), "eth9");
    assert_eq!(composed.get_mtu(), 1400);
    composed.build().expect("the settings compose a stack");

    // Both protocols off is the one combination the flags can name and the
    // stack has no answer for, and it is the library that says so.
    let neither = parse_run(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-no-ipv4",
        "--netstack-no-ipv6",
        "/bin/true",
    ])
    .expect("a valid command line");
    assert!(flags_stack(&neither).is_err());
}

#[test]
fn the_destination_rule_flags_reach_the_stack() {
    use ferroday_cage::Transport;

    let options = run_options(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-allow",
        "192.0.2.0/24",
        "--netstack-allow",
        "tcp:[2001:db8::/32]:443",
        "--netstack-deny",
        "192.0.2.7:22",
        "/bin/true",
    ]);
    let written = |rules: &[DestinationRule]| -> Vec<String> {
        rules.iter().map(ToString::to_string).collect()
    };
    assert_eq!(
        written(&options.netstack_allow),
        ["192.0.2.0/24", "tcp:[2001:db8::/32]:443"]
    );
    assert_eq!(written(&options.netstack_deny), ["192.0.2.7:22"]);
    let stack = flags_stack(&options).expect("address rules compose a stack");
    assert!(stack.forwards(Transport::Tcp, "192.0.2.8:22".parse().unwrap()));
    assert!(!stack.forwards(Transport::Tcp, "192.0.2.7:22".parse().unwrap()));
    assert!(!stack.forwards(Transport::Udp, "[2001:db8::1]:443".parse().unwrap()));
    assert!(!stack.forwards(Transport::Tcp, "203.0.113.9:443".parse().unwrap()));

    // A rule outside the grammar is a usage error naming its flag.
    for flag in ["--netstack-allow", "--netstack-deny"] {
        let err = parse_error(&["--rootfs", "/r", "--netstack", flag, "example.com:0", "/x"]);
        assert!(err.starts_with(flag) && err.contains("port 0"), "{err}");
    }
    // A name rule composes a stack whose nameserver resolves its names,
    // and one the library cannot use is refused where the stack is built:
    // an allow name rule without the nameserver. A deny name rule there
    // still refuses the servers flows name.
    let name_rule = |kind: &str| {
        run_options(&[
            "--rootfs",
            "/r",
            "--netstack",
            kind,
            "example.com",
            "--netstack-no-nameserver",
            "/bin/true",
        ])
    };
    flags_stack(&run_options(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-allow",
        "example.com",
        "/bin/true",
    ]))
    .expect("a name rule composes a stack");
    flags_stack(&name_rule("--netstack-deny"))
        .expect("a deny name rule composes a stack without the nameserver");
    let err = flags_stack(&name_rule("--netstack-allow"))
        .expect_err("an allow name rule without a nameserver");
    assert!(err.to_string().contains("example.com"), "{err}");
    // And like every --netstack-* flag, each needs --netstack.
    let err = parse_error(&["--rootfs", "/r", "--netstack-allow", "192.0.2.0/24", "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn netstack_names_the_stacks_nameserver_unless_the_run_says_otherwise() {
    let stack = NetStack::default();
    let named = |builder: CageBuilder| {
        name_the_stacks_nameserver(builder, &stack)
            .get_nameservers()
            .to_vec()
    };
    let base = || Cage::builder().rootfs("/r").command("/bin/true");
    assert_eq!(named(base()), stack.nameservers());
    assert_eq!(
        named(Cage::builder().host_rootfs().command("/bin/true")),
        stack.nameservers(),
        "the host's own root takes the file too",
    );
    assert!(named(base().resolv_conf(false)).is_empty());
    assert!(named(base().managed_mounts(false)).is_empty());
    assert!(named(base().bind_ro("/etc/hosts", "/etc/resolv.conf")).is_empty());
    let own = [IpAddr::from([192, 0, 2, 53])];
    assert_eq!(named(base().nameservers(own)), own, "the run's own stand");
    let off = NetStack::builder()
        .nameserver(false)
        .build()
        .expect("a stack without a nameserver");
    assert!(
        name_the_stacks_nameserver(base(), &off)
            .get_nameservers()
            .is_empty()
    );
}
