use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use ferroday_cage::provision::ProvisionError;
use ferroday_cage::{DestinationRule, IdentityMap};

use super::*;
use crate::args::AlpineKeys;
use crate::args::fixture::{parse_args, parse_error, parse_run, run_options};
use crate::launch::fixture::flags_stack;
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
