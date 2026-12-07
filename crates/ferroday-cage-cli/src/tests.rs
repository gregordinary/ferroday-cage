use super::*;
use crate::exit::FAILED;

/// Parses an argument list given as string slices.
fn parse_args(args: &[&str]) -> Result<Invocation, String> {
    parse(args.iter().map(OsString::from))
}

/// The usage error `args` produces, panicking if it is accepted instead.
fn parse_error(args: &[&str]) -> String {
    match parse_args(args) {
        Err(message) => message,
        Ok(_) => panic!("{args:?} should be refused"),
    }
}

#[test]
fn a_misspelled_flag_suggests_the_one_it_was_meant_to_be() {
    // With this many flags, several sharing long prefixes, a report that
    // says only that an option is unrecognized leaves the reader to find
    // the difference by eye.
    for (typed, meant) in [
        ("--rootsf", "--rootfs"),
        ("--seccomp-alow", "--seccomp-allow"),
        ("--no-prc", "--no-proc"),
        ("--bnid", "--bind"),
        ("--debian-includ", "--debian-include"),
        // A flag typed short: too far in edit distance on a long name,
        // caught by the prefix rule instead.
        ("--netstack-host-loop", "--netstack-host-loopback"),
        // A counterpart named only in the closing prose is still offered,
        // because the candidates come from the whole help text.
        ("--managed-mount", "--managed-mounts"),
    ] {
        let error = parse_error(&[typed]);
        assert!(
            error.contains(&format!("Try 'fcage {meant}'.")),
            "{typed} should have suggested {meant}, got {error:?}",
        );
        assert!(error.contains(typed), "the report drops what was typed");
    }
}

#[test]
fn a_joined_value_does_not_hide_the_flag_it_misspells() {
    // `--flag=value` names its flag before the `=`. Weighing the whole
    // argument against the roster compares a value against flag names and
    // finds nothing near, so the one form of an option draws a suggestion
    // and the other does not.
    let error = parse_error(&["--rootsf=/srv/alpine"]);
    assert!(
        error.contains("Try 'fcage --rootfs'."),
        "the joined form drew no suggestion: {error:?}",
    );
}

#[test]
fn an_option_of_another_mode_names_that_mode() {
    // The candidates come from the whole help, which documents every mode,
    // so a launch would otherwise answer `--export-to` with `--export-to`.
    for typed in ["--export-to", "--export-to=out.tar", "--clamp-mtime"] {
        let error = parse_error(&["--rootfs", "/srv/alpine", typed, "/bin/sh"]);
        assert!(
            error.contains("is an option of --export-rootfs"),
            "{typed} was not attributed to its mode: {error:?}",
        );
        assert!(
            !error.contains("Try 'fcage --export-to'."),
            "{typed} was answered with the spelling just refused: {error:?}",
        );
    }
}

#[test]
fn a_mode_suggests_a_misspelling_of_its_own_vocabulary() {
    // A mode's parser refuses everything but its own options, so without
    // this a misspelling of one of them reads as a launch flag given to the
    // wrong invocation.
    let error = parse_error(&["--export-rootfs", "/roots/a", "--clamp-mtme", "5"]);
    assert!(
        error.contains("Try 'fcage --clamp-mtime'."),
        "the export mode did not answer its own misspelling: {error:?}",
    );
    let error = parse_error(&["--remove-rootfs", "/roots/a", "--identity-mp", "single"]);
    assert!(
        error.contains("Try 'fcage --identity-map'."),
        "the removal mode did not answer its own misspelling: {error:?}",
    );
    // A launch flag is still the conflict it is, not a near miss.
    let error = parse_error(&["--remove-rootfs", "/roots/a", "--hostname", "box"]);
    assert!(
        error.contains("cannot be used with --remove-rootfs"),
        "a launch flag stopped reading as a conflict: {error:?}",
    );
}

#[test]
fn a_commands_own_flags_do_not_choose_the_mode() {
    // Past `--` every argument belongs to the command, including one spelled
    // like a mode of fcage's. Scanning the whole vector for a mode flag
    // makes a tool with an --export-rootfs option of its own unrunnable.
    let invocation = parse_args(&[
        "--rootfs",
        "/srv/alpine",
        "--",
        "/bin/mytool",
        "--export-rootfs",
        "/tmp/out",
    ])
    .expect("the launch parses");
    let Invocation::Run(options) = invocation else {
        panic!("the invocation is a launch, not a mode");
    };
    assert_eq!(
        options.command_line,
        ["/bin/mytool", "--export-rootfs", "/tmp/out"],
    );
}

#[test]
fn a_commands_own_flags_do_not_choose_the_mode_without_a_separator() {
    // `--` is optional, and the synopsis says so: the command is the first
    // argument that is neither an option nor the value of one, and
    // everything after it is the command's. A pre-scan that stopped only at
    // `--` read a mode flag out of the command's own arguments, ran the
    // mode's parser, and reported the launch flag it then met as the
    // problem -- blaming --rootfs for an export nobody asked for.
    let invocation = parse_args(&[
        "--rootfs",
        "/srv/alpine",
        "/bin/mytool",
        "--export-rootfs",
        "/tmp/out",
    ])
    .expect("the launch parses");
    let Invocation::Run(options) = invocation else {
        panic!("the invocation is a launch, not a mode");
    };
    assert_eq!(
        options.command_line,
        ["/bin/mytool", "--export-rootfs", "/tmp/out"],
    );
}

#[test]
fn a_mode_flag_after_another_flags_value_still_chooses_the_mode() {
    // The other half of the same rule: a flag's value is not the command,
    // so the walk goes past it. Reading `/tmp/out` as the command would
    // stop the scan before it reached the flag that selects the mode.
    let invocation = parse_args(&["--export-to", "/tmp/out", "--export-rootfs", "/roots/a"])
        .expect("the export parses");
    assert!(
        matches!(invocation, Invocation::Export { .. }),
        "the invocation is an export",
    );
}

#[test]
fn a_two_value_flag_does_not_hide_the_command() {
    // A pair counts as two, so the argument after them is the command
    // rather than the second half of the pair.
    let invocation = parse_args(&["--rootfs", "/srv/a", "--setenv", "K", "V", "/bin/sh"])
        .expect("the launch parses");
    let Invocation::Run(options) = invocation else {
        panic!("the invocation is a launch, not a mode");
    };
    assert_eq!(options.command_line, ["/bin/sh"]);
    assert_eq!(options.setenv.len(), 1);
}

/// The flags a mode requires beside the one that selects it, given so a
/// test of one of its options reaches that option rather than the
/// refusal of what is missing.
fn mode_companions(owner: &str) -> &'static [&'static str] {
    match owner {
        "--apply-changes" => &["--overlay-lower", "/roots/l", "--to", "/roots/t"],
        "--changes" => &["--overlay-lower", "/roots/l"],
        _ => &[],
    }
}

#[test]
fn every_option_of_a_mode_is_refused_by_a_launch_and_taken_by_its_mode() {
    // The roster is the table's `mode`, so this is what keeps that honest:
    // every flag it files under a mode must be one a launch refuses and
    // that mode accepts, or the suggester attributes a flag to the wrong
    // mode.
    let options: Vec<&Flag> = FLAGS
        .iter()
        .filter(|flag| {
            !matches!(flag.mode, Mode::Launch | Mode::Help | Mode::Version) && !flag.selects
        })
        .collect();
    assert!(!options.is_empty(), "the roster is not empty");
    for flag in options {
        let long = flag.long;
        let owner = owning_mode_flag(long).expect("a mode's option names its mode");
        assert_eq!(
            FLAGS
                .iter()
                .find(|entry| entry.long == owner)
                .map(|entry| entry.mode),
            Some(flag.mode),
            "{long} is attributed to {owner}, which selects another mode",
        );
        let launch = parse_error(&["--rootfs", "/srv/alpine", long, "/bin/sh"]);
        assert!(
            launch.contains("unrecognized option"),
            "a launch accepts {long}, which the roster calls {owner}'s: {launch:?}",
        );
        let mut args = vec![owner, "/roots/a"];
        args.extend_from_slice(mode_companions(owner));
        args.push(long);
        if flag.arity() != Arity::Bare {
            args.push("1700000000");
        }
        let taken = parse_args(&args);
        assert!(
            taken.is_ok(),
            "{owner} refuses {long}, which the roster calls its own: {:?}",
            taken.err(),
        );
    }
}

#[test]
fn a_provision_and_exit_run_refuses_a_launch_flag() {
    // Nothing is launched, so a launch flag has nothing to configure. The
    // parser refuses every other no-effect combination; dropping this one
    // would leave a caller believing a sandbox was shaped as written.
    let error = parse_error(&[
        "--rootfs",
        "/roots/trixie",
        "--provision-debian",
        "trixie",
        "--hostname",
        "box",
    ]);
    assert!(
        error.contains("--hostname configures a launch"),
        "the dropped flag went unreported: {error:?}",
    );
    // The provisioning vocabulary itself is accepted, and so is anything at
    // all once a command is given.
    assert!(
        parse_args(&[
            "--rootfs",
            "/roots/trixie",
            "--provision-debian",
            "trixie",
            "--debian-arch",
            "amd64",
        ])
        .is_ok()
    );
    assert!(
        parse_args(&[
            "--rootfs",
            "/roots/trixie",
            "--provision-debian",
            "trixie",
            "--hostname",
            "box",
            "/bin/sh",
        ])
        .is_ok()
    );
    // A value is the flag's, whatever it looks like: a directory named
    // `--mydir` is a rootfs, not a launch flag nobody gave.
    let Invocation::Run(options) = parse_args(&["--rootfs", "--mydir", "--provision-tar", "t.tar"])
        .expect("a value spelled like an option is still a value")
    else {
        panic!("the invocation is a provisioning run");
    };
    assert_eq!(options.rootfs.as_deref(), Some(Path::new("--mydir")));
    // A trailing separator with nothing after it names no launch setting:
    // it introduces a command line rather than configuring one, and the run
    // it ends is the provisioning run it was already.
    assert!(
        parse_args(&[
            "--rootfs",
            "/roots/trixie",
            "--provision-debian",
            "trixie",
            "--"
        ])
        .is_ok()
    );
}

/// The options of a parsed invocation, or a panic naming what went wrong.
fn run_options(args: &[&str]) -> Box<Options> {
    match parse_args(args) {
        Ok(Invocation::Run(options)) => options,
        Ok(_) => panic!("{args:?} should parse as a run"),
        Err(error) => panic!("{args:?} should parse: {error}"),
    }
}

#[test]
fn the_alpine_options_reach_the_builder_they_mirror() {
    let options = run_options(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-arch",
        "aarch64",
        "--alpine-include",
        "build-base,git",
        "--alpine-include",
        "curl",
        "--alpine-exclude",
        "docs",
        "--alpine-components",
        "main,community",
        "--alpine-cache",
        "/var/cache/apk",
        "--alpine-extract-only",
    ]);
    assert_eq!(options.provision_alpine.as_deref(), Some("v3.23"));
    assert_eq!(options.alpine_arch.as_deref(), Some("aarch64"));
    // Repeatable and comma-separated, as the Debian list flags are.
    assert_eq!(options.alpine_include, ["build-base", "git", "curl"]);
    assert_eq!(options.alpine_exclude, ["docs"]);
    assert_eq!(options.alpine_components, ["main", "community"]);
    assert!(options.alpine_extract_only);
}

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
fn a_repository_spec_states_one_primary_mirror_and_names_it_mirror() {
    // A repository's primary mirror is written into the finished root, so a
    // spec that promoted a backstop would leave that root permanently
    // fetching from what the caller meant as a fetch-time backstop, and one
    // that demoted a repeated mirror= would quietly reorder the walk.
    for (flag, spec) in [
        (
            "--alpine-repository",
            "release=v26.06 keys=postmarketos mirror-fallback=http://backstop.invalid",
        ),
        (
            "--debian-repository",
            "suite=trixie mirror-fallback=http://backstop.invalid",
        ),
    ] {
        let error = parse_error(&[
            "--rootfs",
            "/roots/r",
            "--provision-alpine",
            "v3.23",
            flag,
            spec,
        ]);
        assert!(error.contains("mirror-fallback="), "{flag}: {error}");
        assert!(error.contains("was not given"), "{flag}: {error}");
    }

    for (flag, spec) in [
        (
            "--alpine-repository",
            "release=v26.06 keys=postmarketos mirror=http://one.invalid \
                 mirror=http://two.invalid",
        ),
        (
            "--debian-repository",
            "suite=trixie mirror=http://one.invalid mirror=http://two.invalid",
        ),
    ] {
        let error = parse_error(&[
            "--rootfs",
            "/roots/r",
            "--provision-alpine",
            "v3.23",
            flag,
            spec,
        ]);
        assert!(error.contains("given twice"), "{flag}: {error}");
    }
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
fn the_gentoo_binhost_options_reach_the_builder_they_mirror() {
    let options = run_options(&[
        "--rootfs",
        "/roots/gentoo",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "amd64-openrc",
        "--gentoo-binhost",
        "x86-64",
        "--gentoo-install",
        "dev-vcs/git[keyring]",
        "--gentoo-install=app-editors/vim",
        // Space-separated, because a caller states a taste as a list
        // rather than one flag at a time.
        "--gentoo-prefer-use",
        "-X gtk",
        "--gentoo-prefer-use=keyring",
    ]);
    assert_eq!(options.gentoo_binhost.as_deref(), Some("x86-64"));
    assert_eq!(
        options.gentoo_install,
        ["dev-vcs/git[keyring]", "app-editors/vim"],
    );
    assert_eq!(options.gentoo_prefer_use, ["-X", "gtk", "keyring"]);
    let options = run_options(&[
        "--rootfs",
        "/roots/gentoo",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "amd64-openrc",
        "--gentoo-binhost",
        "x86-64",
        "--gentoo-plan",
        "/plans/binhost.plan",
    ]);
    assert_eq!(
        options.gentoo_plan.as_deref(),
        Some(Path::new("/plans/binhost.plan")),
    );
}

#[test]
fn the_gentoo_binhost_listings_are_modes_of_their_own() {
    // Each reads and exits, so each parses on its own and refuses a flag
    // that configures a launch it will not perform.
    match parse_args(&["--gentoo-packages", "amd64", "--gentoo-binhost", "x86-64"])
        .expect("the listing parses")
    {
        Invocation::GentooPackages {
            architecture,
            binhost,
            ..
        } => {
            assert_eq!(architecture, "amd64");
            assert_eq!(binhost, "x86-64");
        }
        _ => panic!("expected a binhost listing"),
    }
    match parse_args(&["--gentoo-installed=/roots/gentoo"]).expect("the listing parses") {
        Invocation::GentooInstalled { root } => assert_eq!(root, Path::new("/roots/gentoo")),
        _ => panic!("expected an installed listing"),
    }
    // A flag belonging to a launch is a conflict rather than something the
    // listing quietly ignores.
    let error = parse_error(&["--gentoo-packages", "amd64", "--rootfs", "/roots/x"]);
    assert!(error.contains("--gentoo-packages"), "{error}");
    let error = parse_error(&["--gentoo-installed", "/roots/x", "--gentoo-mirror", "u"]);
    assert!(error.contains("--gentoo-installed"), "{error}");
    // And each requires its value.
    assert!(parse_error(&["--gentoo-installed"]).contains("requires a value"));
    // The binhost tree has no default, so a listing that names none is the
    // usage error it is rather than a run the layer refuses.
    let error = parse_error(&["--gentoo-packages", "amd64"]);
    assert!(
        error.contains("--gentoo-packages requires --gentoo-binhost"),
        "{error}"
    );
}

#[test]
fn the_gentoo_options_reach_the_builder_they_mirror() {
    let options = run_options(&[
        "--rootfs",
        "/roots/gentoo",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "amd64-hardened-openrc",
        "--gentoo-build-id",
        "20260810T204554Z",
        "--gentoo-mirror",
        "http://mirror.invalid/gentoo",
        "--gentoo-mirror-fallback",
        "http://backup.invalid/gentoo",
        "--gentoo-cache",
        "/var/cache/stage3",
        "--gentoo-max-pointer-age",
        "7",
    ]);
    // The architecture is the coordinate here rather than a release, since
    // Gentoo publishes one autobuilds tree per architecture and no suite.
    assert_eq!(options.provision_gentoo.as_deref(), Some("amd64"));
    assert_eq!(
        options.gentoo_variant.as_deref(),
        Some("amd64-hardened-openrc"),
    );
    assert_eq!(options.gentoo_build_id.as_deref(), Some("20260810T204554Z"));
    assert_eq!(
        options.gentoo_mirror.as_deref(),
        Some("http://mirror.invalid/gentoo"),
    );
    assert_eq!(
        options.gentoo_mirror_fallback,
        ["http://backup.invalid/gentoo"],
    );
    assert_eq!(options.gentoo_max_pointer_age, Some(Some(7)));

    // The bound is cleared by a word rather than by a number, since no
    // number means "no bound" and a very large one is not the same request.
    let cleared = run_options(&[
        "--rootfs",
        "/roots/gentoo",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant=amd64-openrc",
        "--gentoo-max-pointer-age=none",
    ]);
    assert_eq!(cleared.gentoo_max_pointer_age, Some(None));
    assert_eq!(cleared.gentoo_variant.as_deref(), Some("amd64-openrc"));

    let error = parse_error(&[
        "--rootfs",
        "/roots/gentoo",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "amd64-openrc",
        "--gentoo-max-pointer-age",
        "a-while",
    ]);
    assert!(error.contains("number of days or 'none'"), "{error}");
}

#[test]
fn a_gentoo_bootstrap_names_the_variant_it_installs() {
    // The archive publishes twenty-one stage3s for amd64 alone with no
    // default among them, so the refusal belongs at the command line rather
    // than after two archive fetches.
    let error = parse_error(&["--rootfs", "/roots/gentoo", "--provision-gentoo", "amd64"]);
    assert!(error.contains("--gentoo-variant"), "{error}");
    assert!(error.contains("--gentoo-variants"), "{error}");
}

#[test]
fn the_gentoo_listings_are_modes_of_their_own() {
    // Each reads and prints rather than launching anything, so each takes
    // its own vocabulary and refuses every launch flag -- the shape a
    // removal and an export already have.
    match parse_args(&[
        "--gentoo-variants",
        "arm64",
        "--gentoo-mirror",
        "http://mirror.invalid/gentoo",
        "--gentoo-mirror-fallback=http://backup.invalid/gentoo",
        "--gentoo-max-pointer-age=none",
    ])
    .expect("the listing parses")
    {
        Invocation::GentooVariants {
            architecture,
            mirror,
            fallbacks,
            max_pointer_age,
        } => {
            assert_eq!(architecture, "arm64");
            assert_eq!(mirror.as_deref(), Some("http://mirror.invalid/gentoo"));
            assert_eq!(fallbacks, ["http://backup.invalid/gentoo"]);
            assert_eq!(max_pointer_age, Some(None));
        }
        _ => panic!("expected a variant listing"),
    }

    // The two flags mean here what they mean on a provisioning command
    // line, which is what keeps one command line from reading an archive
    // the other would not. A backstop given alone backs the default archive
    // rather than replacing it, so nothing names the primary here.
    let listing = |args: &[&str]| match parse_args(args).expect("the listing parses") {
        Invocation::GentooVariants {
            mirror, fallbacks, ..
        } => (mirror, fallbacks),
        _ => panic!("expected a variant listing"),
    };
    assert_eq!(
        listing(&[
            "--gentoo-variants",
            "amd64",
            "--gentoo-mirror-fallback",
            "http://backup.invalid/gentoo",
        ]),
        (None, vec!["http://backup.invalid/gentoo".to_string()]),
    );
    // Repeating one flag takes the last value, as it does everywhere else
    // in the tool.
    assert_eq!(
        listing(&[
            "--gentoo-variants",
            "amd64",
            "--gentoo-mirror",
            "http://a.invalid",
            "--gentoo-mirror",
            "http://b.invalid",
        ]),
        (Some("http://b.invalid".to_string()), Vec::new()),
    );

    assert!(matches!(
        parse_args(&["--gentoo-keyring-horizon"]).expect("the horizon parses"),
        Invocation::GentooKeyring,
    ));

    // A launch flag alongside either is a usage error rather than a setting
    // with no effect.
    let error = parse_error(&["--gentoo-variants", "amd64", "--rootfs", "/roots/gentoo"]);
    assert!(error.contains("--rootfs"), "{error}");
    let error = parse_error(&["--gentoo-keyring-horizon", "--gentoo-mirror", "http://x"]);
    assert!(error.contains("--gentoo-mirror"), "{error}");
}

#[test]
fn the_host_report_takes_only_json_and_print_resolved_rides_a_launch() {
    assert!(matches!(
        parse_args(&["--host-report"]).expect("the report parses"),
        Invocation::HostReport { json: false },
    ));
    // A launch flag alongside the report is a usage error rather than a
    // setting with no effect.
    let error = parse_error(&["--host-report", "--rootfs", "/roots/a"]);
    assert!(error.contains("--rootfs"), "{error}");

    // --print-resolved is a launch's, plain or restricted.
    let options = run_options(&["--print-resolved", "--host-rootfs", "/bin/true"]);
    assert!(options.print_resolved && !options.json);
    let options = run_options(&[
        "--restrict",
        "--landlock-ro",
        "/usr",
        "--print-resolved",
        "/bin/true",
    ]);
    assert!(options.print_resolved && options.restrict);
}

#[test]
fn json_is_taken_by_every_listing_and_refused_by_a_launch_that_lists_nothing() {
    // Before or after the flag that selects the mode, since the pre-scan
    // walks past a bare flag as it walks past any other.
    for args in [["--host-report", "--json"], ["--json", "--host-report"]] {
        assert!(matches!(
            parse_args(&args).expect("the report parses"),
            Invocation::HostReport { json: true },
        ));
    }
    assert!(matches!(
        parse_args(&[
            "--changes",
            "/roots/u",
            "--overlay-lower",
            "/roots/l",
            "--json"
        ])
        .expect("the listing parses"),
        Invocation::Changes { json: true, .. },
    ));
    assert!(matches!(
        parse_args(&[
            "--json",
            "--apply-changes",
            "/roots/u",
            "--overlay-lower",
            "/roots/l",
            "--to",
            "/roots/l",
        ])
        .expect("the apply parses"),
        Invocation::ApplyChanges { json: true, .. },
    ));
    let options = run_options(&["--print-resolved", "--json", "--host-rootfs", "/bin/true"]);
    assert!(options.print_resolved && options.json);

    // A launch that prints no listing has nothing for it to change, and
    // the refusal names what does write JSON.
    let error = parse_error(&["--json", "--host-rootfs", "/bin/true"]);
    assert!(
        error.contains("--json requires --print-resolved"),
        "{error}"
    );
    assert!(error.contains("--events"), "{error}");
    // A mode that prints no listing does not take it.
    let error = parse_error(&["--remove-rootfs", "/roots/a", "--json"]);
    assert!(error.contains("--json"), "{error}");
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
fn the_alpine_options_require_the_provisioner_they_configure() {
    let error = parse_error(&[
        "--rootfs",
        "/roots/alpine",
        "--alpine-include",
        "build-base",
        "/bin/sh",
    ]);
    assert!(
        error.contains("the --alpine-* options require --provision-alpine"),
        "{error}",
    );
}

#[test]
fn the_gentoo_options_require_the_provisioner_they_configure() {
    let error = parse_error(&[
        "--rootfs",
        "/roots/gentoo",
        "--gentoo-variant",
        "amd64-openrc",
        "/bin/sh",
    ]);
    assert!(
        error.contains("the --gentoo-* options require --provision-gentoo"),
        "{error}",
    );
}

#[test]
fn a_mode_answers_help_rather_than_taking_it_as_a_path() {
    // `--remove-rootfs` takes the next argument, so without an answer up
    // front `fcage --remove-rootfs --help` deletes a directory named
    // `--help` — or, finding none, exits 0 having printed nothing.
    for args in [
        ["--remove-rootfs", "--help"].as_slice(),
        ["--export-rootfs", "--help"].as_slice(),
        ["--remove-rootfs", "/roots/a", "--help"].as_slice(),
    ] {
        assert!(
            matches!(parse_args(args), Ok(Invocation::Help)),
            "{args:?} did not ask for help",
        );
    }
    assert!(matches!(
        parse_args(&["--export-rootfs", "--version"]),
        Ok(Invocation::Version)
    ));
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
    // closed, as a `2>&1 | head` does once `head` has its lines.
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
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
fn a_netstack_table_the_stack_s_format_refuses_names_the_table() {
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-netstack-refused");
    let profile = dir.join("profile.toml");
    for (table, named) in [
        ("[netstack]\ngateway = \"10.0.2.1\"\n", "gateway"),
        ("[netstack]\nallow = [\"example.com:0\"]\n", "port 0"),
        ("netstack = 1\n", "integer"),
    ] {
        std::fs::write(&profile, format!("rootfs = \"/tmp\"\n{table}"))
            .expect("the profile is written");
        let Err(error) = load_profile(&profile, false) else {
            panic!("{table:?} loaded");
        };
        assert!(error.contains("in its [netstack] table"), "{error}");
        assert!(error.contains(named), "{error}");
    }
}

#[test]
fn a_restricted_profile_carries_nothing_the_flags_would_add_to() {
    // The Landlock flags add grants to a profile's table, and a run-as
    // identity keeps whatever capabilities the profile keeps, so under
    // --restricted-profile a profile carries neither. Nor does it carry a
    // link, which the setup makes before any confinement applies, or a
    // network stack, whose settings reach the host's loopback and its
    // listeners. The same profile loads under --profile, which trusts it.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-refusals");
    let profile = dir.join("profile.toml");
    for (table, refused) in [
        (
            "[[hardening.landlock-fs]]\naccess = \"rwx\"\npath = \"/\"\n",
            "landlock-fs",
        ),
        (
            "[[hardening.landlock-net]]\naccess = \"c\"\nport = 443\n",
            "landlock-net",
        ),
        ("[hardening]\nkeep-caps = [\"dac-override\"]\n", "keep-caps"),
        (
            "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
                 path = \"/etc/ld.so.preload\"\n",
            "a symbolic link",
        ),
        (
            "[netstack]\nallow = [\"example.com:443\"]\n",
            "[netstack] table is refused",
        ),
    ] {
        std::fs::write(&profile, format!("rootfs = \"/tmp\"\n{table}"))
            .expect("the profile is written");
        let Err(error) = load_profile(&profile, true) else {
            panic!("--restricted-profile accepted {table}");
        };
        assert!(error.contains(refused), "{error}");
        assert!(load_profile(&profile, false).is_ok(), "{table}");
    }
}

#[test]
fn a_profile_s_parse_failure_quotes_no_control_character() {
    // A raw escape sequence in a key or a string fails to parse, and the
    // parser's diagnostic quotes the line it failed on. Written to the
    // terminal raw, this one would set its clipboard; it is quoted escaped.
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-hostile-profile");
    let profile = dir.join("profile.toml");
    for line in [
        "workdir = \"/x\u{1b}]52;c;aGk=\u{7}\"",
        "bogus\u{1b}]52;c;aGk=\u{7} = 1",
    ] {
        std::fs::write(&profile, format!("rootfs = \"/tmp\"\n{line}\n"))
            .expect("the profile is written");
        for restricted in [true, false] {
            let Err(error) = load_profile(&profile, restricted) else {
                panic!("{line:?} parsed");
            };
            assert!(error.contains("TOML parse error"), "{error:?}");
            assert!(!error.contains(['\u{1b}', '\u{7}']), "{error:?}");
            assert!(error.contains("\\u{1b}]52"), "{error:?}");
        }
    }
    // JSON spells the sequence as escapes, which the parser decodes into
    // the characters, and both a parse failure and a refusal quote a key.
    for document in [
        r#"{"rootfs": "/tmp", "bogus\u001b]52;c;aGk=\u0007": 1}"#,
        r#"{"rootfs": "/tmp", "x\u001b]52;c;aGk=\u0007": 1, "x\u001b]52;c;aGk=\u0007": 2}"#,
    ] {
        std::fs::write(&profile, document).expect("the profile is written");
        for restricted in [true, false] {
            let Err(error) = load_profile(&profile, restricted) else {
                panic!("{document:?} loaded");
            };
            assert!(!error.contains(['\u{1b}', '\u{7}']), "{error:?}");
            assert!(error.contains("\\u{1b}]52"), "{error:?}");
        }
    }
}

#[test]
fn a_profile_s_first_byte_tells_json_from_toml() {
    for (text, format) in [
        ("{}", ProfileFormat::Json),
        (" \t\r\n{\"rootfs\": \"/tmp\"}", ProfileFormat::Json),
        ("rootfs = \"/tmp\"\n", ProfileFormat::Toml),
        ("# {\"rootfs\": \"/tmp\"}\n", ProfileFormat::Toml),
        // TOML's comment and a vertical tab are not JSON's whitespace, so
        // what follows them is not read as JSON.
        ("\u{b}{}", ProfileFormat::Toml),
        ("", ProfileFormat::Toml),
    ] {
        assert_eq!(ProfileFormat::of(text), format, "{text:?}");
    }
}

/// The profiles the library's examples ship, beside this crate.
fn example_profiles() -> Vec<PathBuf> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ferroday-cage/examples");
    let mut profiles = Vec::new();
    for dir in [examples.clone(), examples.join("orchestrator-profiles")] {
        for entry in std::fs::read_dir(&dir).expect("the examples are readable") {
            let path = entry.expect("an example").path();
            if path.extension() == Some(OsStr::new("toml")) {
                profiles.push(path);
            }
        }
    }
    profiles.sort();
    profiles
}

#[test]
fn every_example_profile_loads_alike_as_toml_and_as_json() {
    // The JSON is the TOML document's own data, written by a serializer
    // that knows nothing of profiles, so this holds the two readers to one
    // schema rather than to two lists of keys kept in step.
    let profiles = example_profiles();
    assert!(profiles.len() >= 4, "the examples are found: {profiles:?}");
    let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-json-examples");
    for toml_profile in profiles {
        let text = std::fs::read_to_string(&toml_profile).expect("the example is readable");
        let table: toml::Table = text.parse().expect("the example is TOML");
        let json_profile = dir.join("profile.json");
        std::fs::write(
            &json_profile,
            serde_json::to_string_pretty(&table).expect("the example is JSON"),
        )
        .expect("the profile is written");
        for restricted in [false, true] {
            let (as_toml, as_json) = (
                load_profile(&toml_profile, restricted),
                load_profile(&json_profile, restricted),
            );
            match (as_toml, as_json) {
                (Ok(as_toml), Ok(as_json)) => {
                    assert_eq!(
                        format!("{:?}", as_toml.builder),
                        format!("{:?}", as_json.builder),
                        "{}",
                        toml_profile.display(),
                    );
                    assert_eq!(
                        format!("{:?}", as_toml.stack),
                        format!("{:?}", as_json.stack),
                        "{}",
                        toml_profile.display(),
                    );
                }
                // A restricted load refuses a trusted example's keys
                // alike, naming the same key.
                (Err(as_toml), Err(as_json)) => {
                    assert!(restricted, "{}: {as_toml}", toml_profile.display());
                    let refusal = |error: &str| {
                        error
                            .split_once(": ")
                            .map(|(_, refusal)| refusal.to_string())
                    };
                    assert_eq!(
                        refusal(&as_toml),
                        refusal(&as_json)
                            .map(|refusal| refusal
                                .replace("\"netstack\" member", "[netstack] table")),
                        "{}",
                        toml_profile.display(),
                    );
                }
                (as_toml, as_json) => panic!(
                    "{} loads one way only: {:?} {:?}",
                    toml_profile.display(),
                    as_toml.err(),
                    as_json.err(),
                ),
            }
        }
    }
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
fn a_string_resembling_no_flag_is_reported_without_a_guess() {
    // A suggestion is worth having only where it is likely to be right.
    for typed in ["--qqqzzz", "--", "-x", "--wildly-unlike-anything"] {
        let error = parse_error(&[typed]);
        assert!(
            !error.contains("Try 'fcage --"),
            "{typed} drew a suggestion out of nothing: {error:?}",
        );
    }
    // The mode parsers ask the same question of their own vocabularies, and
    // a run of dashes is every flag's prefix: the abbreviation rule would
    // otherwise answer a bare `--` with whichever flag sorts first.
    for typed in ["--", "-", "---"] {
        assert_eq!(
            nearest_flag(typed, &["--identity-map", "--remove-rootfs"]),
            None
        );
        let error = parse_error(&["--remove-rootfs=/roots/a", typed]);
        assert!(
            !error.contains("Try 'fcage --"),
            "{typed} drew a suggestion out of nothing: {error:?}",
        );
    }
    // And a flag genuinely typed short still draws one.
    assert_eq!(
        nearest_flag("--remove", &["--identity-map", "--remove-rootfs"]),
        Some("--remove-rootfs"),
    );
}

#[test]
fn an_alpine_key_set_that_names_nothing_is_a_usage_error() {
    // Read as a path, an empty selector names the working directory: the
    // run then ends at an io failure about a directory the caller never
    // typed, exit 125, rather than at the usage error it is.
    let error = parse_error(&[
        "--rootfs",
        "/r",
        "--alpine-repository",
        "release=v3.23 mirror=http://dl-cdn.alpinelinux.org/alpine keys=",
        "/bin/true",
    ]);
    assert!(error.contains("names no key set"), "{error}");
    // The three forms it does take still parse.
    assert_eq!(
        parse_alpine_keys("--flag", "alpine"),
        Ok(AlpineKeys::Alpine)
    );
    assert_eq!(
        parse_alpine_keys("--flag", "postmarketos"),
        Ok(AlpineKeys::PostmarketOs)
    );
    assert_eq!(
        parse_alpine_keys("--flag", "keys"),
        Ok(AlpineKeys::Dir(PathBuf::from("keys")))
    );
}

/// The flag names a stretch of the help's prose spells, in order: each
/// whitespace-separated token that is one once the punctuation around it
/// is trimmed.
fn prose_flag_names(prose: &str) -> Vec<&str> {
    prose
        .split_whitespace()
        .map(|token| token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
        .filter(|name| name.starts_with("--") && name.len() > 2 && !name.ends_with('-'))
        .collect()
}

#[test]
fn every_flag_the_parser_accepts_is_in_the_help() {
    // The parser's vocabulary and the help's contents are one list, so an
    // entry cannot be missing from either. What is left to check is the
    // flags the help documents in prose rather than as an entry: the
    // counterpart toggles, listed in the closing paragraphs. A flag filed
    // there and then forgotten in the prose is documented nowhere, and the
    // suggester could never offer it.
    let usage = usage();
    for flag in FLAGS {
        if flag.section != Section::Counterpart {
            // Rendered from the table, so its presence is not a question.
            assert!(
                usage.contains(&format!("  {}", flag.spelled())),
                "the help does not list {}, which is not a prose entry",
                flag.long,
            );
        }
    }

    // The list is one sentence, and it is compared name for name with the
    // counterpart section. A substring test would pass on a counterpart
    // that only appears inside another flag's help, as
    // `--no-stop-with-caller` does in `--stop-with-caller`'s, and would not
    // notice the list naming a flag that is not a counterpart at all.
    let list = usage
        .split_once("Each toggle has a counterpart")
        .and_then(|(_, rest)| rest.split_once("other direction:"))
        .and_then(|(_, rest)| rest.split_once('.'))
        .expect("the closing prose lists the counterparts in one sentence")
        .0;
    let mut listed = prose_flag_names(list);
    listed.sort_unstable();
    let mut counterparts: Vec<&str> = FLAGS
        .iter()
        .filter(|flag| flag.section == Section::Counterpart)
        .map(|flag| flag.long)
        .collect();
    counterparts.sort_unstable();
    assert_eq!(listed, counterparts);
}

#[test]
fn every_flag_the_help_names_in_prose_is_one_the_parser_accepts() {
    // The other direction over the same prose, and what keeps the closing
    // paragraphs from naming a flag that no longer exists. The entries
    // themselves come from the table and cannot.
    let usage = usage();
    let prose = usage
        .split_once("Each toggle")
        .expect("the closing prose")
        .1;
    for name in prose_flag_names(prose) {
        assert!(
            FLAGS.iter().any(|flag| flag.long == name),
            "the closing prose names {name}, which no flag is",
        );
    }
}

#[test]
fn every_flag_the_help_names_is_one_the_parser_accepts() {
    // A flag is offered to each mode's vocabulary in turn, since some
    // belong to one mode only -- `--clamp-mtime` is an export's -- and
    // trying all of them is what covers the whole table.
    for flag in FLAGS {
        if matches!(flag.mode, Mode::Help | Mode::Version) {
            continue;
        }
        let long = flag.long;
        let vocabularies: [Vec<&str>; 4] = [
            vec![long],
            vec!["--remove-rootfs", "/roots/a", long],
            vec!["--export-rootfs", "/roots/a", long],
            vec!["--apply-changes", "/roots/a", long],
        ];
        let recognized = vocabularies.iter().any(|args| match parse_args(args) {
            // A flag needing a value reports that, which is recognition.
            // Only being unknown, or belonging to another mode, is not.
            Err(error) => {
                !error.contains("unrecognized option") && !error.contains("cannot be used with")
            }
            Ok(_) => true,
        });
        assert!(
            recognized,
            "the table holds {long}, which no mode's parser accepts",
        );
    }
}

#[test]
fn the_help_files_every_option_under_a_section() {
    // The options are already ordered by subject; the sections name the
    // groups that ordering makes. An entry above the first header, or
    // after a header that no longer exists, is one a reader has to find by
    // scanning the whole list.
    let usage = usage();
    let mut section: Option<&str> = None;
    for line in usage.lines() {
        if line.ends_with(':') && !line.starts_with(' ') && !line.starts_with("Usage") {
            section = Some(line);
        } else if line.starts_with("  -") {
            assert!(
                section.is_some(),
                "the option {line:?} sits above the first section header",
            );
        }
    }
    // The groups themselves, so a section lost in an edit is caught rather
    // than silently folding its options into the one before it.
    for header in [
        "Provisioning the root filesystem:",
        "Profiles, overlays, and mounts:",
        "Identity and limits:",
        "The command and its process:",
        "Networking:",
        "Hardening:",
        "Turning off what is on by default:",
        "Help and version:",
    ] {
        assert!(
            usage.contains(header),
            "the help lost the section {header:?}"
        );
    }
}

#[test]
fn edit_distance_counts_single_character_edits() {
    assert_eq!(edit_distance("", ""), 0);
    assert_eq!(edit_distance("--rootfs", "--rootfs"), 0);
    // One substitution, one deletion, one insertion.
    assert_eq!(edit_distance("--rootfs", "--roatfs"), 1);
    assert_eq!(edit_distance("--rootfs", "--rootf"), 1);
    assert_eq!(edit_distance("--rootfs", "--rootfss"), 1);
    // A transposition costs two: the distance does not model a swap, which
    // is why two is the bound worth offering a suggestion at.
    assert_eq!(edit_distance("--rootfs", "--rootsf"), 2);
    // Against an empty string the distance is the length, from either
    // side, so the two rows are indexed the same way round.
    assert_eq!(edit_distance("--bind", ""), 6);
    assert_eq!(edit_distance("", "--bind"), 6);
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
fn remove_rootfs_takes_the_identity_map_the_tree_was_written_under() {
    // A tree provisioned under the single-identity map is removed under it
    // too, whichever side of the destination the flag appears on.
    for args in [
        ["--identity-map", "single", "--remove-rootfs", "/roots/a"].as_slice(),
        ["--remove-rootfs", "/roots/a", "--identity-map=single"].as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove { map, .. } => assert_eq!(map, IdentityMap::Single),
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
fn remove_overlay_upper_refuses_what_does_not_apply_to_an_upper() {
    // An upper is not a published rootfs, so its removal takes no lock and
    // `--keep-lock` would be a setting with no effect.
    let error = parse_error(&["--remove-overlay-upper", "/up", "--keep-lock"]);
    assert!(
        error.contains("--keep-lock") && error.contains("--remove-overlay-upper"),
        "{error}"
    );
    // One removal names one tree, of one kind.
    for args in [
        ["--remove-overlay-upper", "/up", "--remove-rootfs", "/r"].as_slice(),
        ["--remove-rootfs=/r", "--remove-overlay-upper=/up"].as_slice(),
    ] {
        let error = parse_error(args);
        assert!(error.contains("are alternatives"), "{args:?}: {error}");
    }
    // A launch option is refused, named against the mode that was asked for.
    let error = parse_error(&["--remove-overlay-upper", "/up", "--rootfs", "/r"]);
    assert!(
        error.contains("--rootfs") && error.contains("--remove-overlay-upper"),
        "{error}"
    );
    assert!(parse_args(&["--remove-overlay-upper"]).is_err());
    assert!(parse_args(&["--remove-overlay-upper", "/up", "/bin/true"]).is_err());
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
fn a_separated_value_is_never_another_flag() {
    // A flag written where a value belongs is a usage error, not the value.
    // `--remove-rootfs --identity-map=subordinate` took the map's spelling
    // as the tree to delete and removed a path of that name in the working
    // directory, reporting success. Every flag taking a separated value has
    // the shape, so the refusal is checked across the modes.
    for args in [
        ["--remove-rootfs", "--identity-map=subordinate"].as_slice(),
        ["--remove-rootfs", "/roots/a", "--identity-map", "--rootfs"].as_slice(),
        ["--rootfs", "--share-net", "/bin/true"].as_slice(),
        ["--bind", "--rootfs", "/target", "/r", "/bin/true"].as_slice(),
        ["--gentoo-variants", "--gentoo-mirror"].as_slice(),
        // An export's own two paths: `--export-to --clamp-mtime=0` wrote an
        // archive named `--clamp-mtime=0`, unclamped, and exited 0.
        [
            "--export-rootfs",
            "/roots/a",
            "--export-to",
            "--clamp-mtime=0",
        ]
        .as_slice(),
        ["--export-rootfs", "--export-to", "/tmp/out.tar"].as_slice(),
    ] {
        let error = parse_error(args);
        assert!(
            error.contains("names a flag"),
            "expected a refusal for {args:?}, got {error:?}"
        );
    }
}

#[test]
fn a_refused_value_suggests_only_the_form_its_flag_accepts() {
    // A one-value flag has a joined form, which is how a value spelled as
    // a flag is written; a two-value flag has none, so suggesting one sends
    // the caller to a spelling the parser then refuses.
    let error = parse_error(&["--remove-rootfs", "--identity-map=single"]);
    assert!(error.contains("--remove-rootfs=VALUE"), "{error}");
    for args in [
        [
            "--rootfs",
            "/r",
            "--bind",
            "--rootfs",
            "/target",
            "/bin/true",
        ]
        .as_slice(),
        [
            "--rootfs",
            "/r",
            "--setenv",
            "NAME",
            "--share-net",
            "/bin/true",
        ]
        .as_slice(),
    ] {
        let error = parse_error(args);
        assert!(error.contains("names a flag"), "{error}");
        assert!(
            !error.contains("=VALUE") && error.contains("no joined form"),
            "{error}"
        );
    }
}

#[test]
fn a_value_that_merely_begins_with_a_dash_is_the_callers() {
    // A USE preference against a flag is written `-flag`, so the refusal
    // above keys on the names the flag table holds rather than on a leading
    // dash.
    let options = parse_run(&[
        "--rootfs",
        "/r",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "openrc",
        "--gentoo-prefer-use",
        "-systemd",
        "/bin/true",
    ])
    .expect("a valid command line");
    assert_eq!(options.gentoo_prefer_use, ["-systemd"]);
}

#[test]
fn a_value_that_is_a_flags_spelling_is_written_joined() {
    // The escape hatch the refusal names, so a path that really is spelled
    // like a flag stays reachable.
    match parse_args(&["--remove-rootfs=--identity-map"]).expect("the removal should parse") {
        Invocation::Remove { dest, .. } => {
            assert_eq!(dest, PathBuf::from("--identity-map"));
        }
        _ => panic!("expected a removal"),
    }
}

#[test]
fn remove_rootfs_refuses_every_launch_option() {
    // The removal vocabulary is closed, so a launch flag is a usage error
    // rather than a setting a removal would silently ignore. This holds for
    // flags added later too: the parser rejects by exhaustion, not by a
    // list kept in step by hand.
    for flag in [
        "--rootfs",
        "--restrict",
        "--share-net",
        "--provision-tar",
        "--profile",
        "--bind",
        "--seccomp",
    ] {
        let error = parse_error(&["--remove-rootfs", "/roots/a", flag]);
        assert!(
            error.contains(flag) && error.contains("--remove-rootfs"),
            "the error should name both flags, got {error:?}"
        );
    }
}

#[test]
fn remove_rootfs_refuses_a_command() {
    let error = parse_error(&["--remove-rootfs", "/roots/a", "/bin/true"]);
    assert!(error.contains("/bin/true"), "{error}");
}

#[test]
fn remove_rootfs_requires_a_destination() {
    assert!(parse_args(&["--remove-rootfs"]).is_err());
    // The map parser rejects the flag as a spelling before it can be
    // mistaken for the destination.
    assert!(parse_args(&["--identity-map", "--remove-rootfs"]).is_err());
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

/// The export an argument list parses to, panicking if it is anything else.
fn parse_export_args(args: &[&str]) -> (PathBuf, Option<PathBuf>, IdentityMap, Option<i64>) {
    match parse_args(args).expect("the export should parse") {
        Invocation::Export {
            source,
            dest,
            map,
            clamp_mtime,
        } => (source, dest, map, clamp_mtime),
        _ => panic!("expected an export for {args:?}"),
    }
}

#[test]
fn export_rootfs_takes_its_settings_in_either_form() {
    for args in [
        [
            "--export-rootfs",
            "/roots/trixie",
            "--export-to",
            "/tmp/out.tar",
            "--identity-map",
            "single",
            "--clamp-mtime",
            "1700000000",
        ]
        .as_slice(),
        [
            "--export-rootfs=/roots/trixie",
            "--export-to=/tmp/out.tar",
            "--identity-map=single",
            "--clamp-mtime=1700000000",
        ]
        .as_slice(),
    ] {
        let (source, dest, map, clamp) = parse_export_args(args);
        assert_eq!(source, PathBuf::from("/roots/trixie"));
        assert_eq!(dest, Some(PathBuf::from("/tmp/out.tar")));
        assert_eq!(map, IdentityMap::Single);
        assert_eq!(clamp, Some(1_700_000_000));
    }
}

#[test]
fn export_rootfs_defaults_to_standard_output_and_the_subordinate_map() {
    // Absent a destination the archive goes to standard output, so it pipes
    // into a compressor without a temporary file. The map default is the
    // one a bundled-delegate sandbox writes under, matching removal, since
    // that is the case that needs the escalation at all.
    let (source, dest, map, clamp) = parse_export_args(&["--export-rootfs", "/roots/a"]);
    assert_eq!(source, PathBuf::from("/roots/a"));
    assert_eq!(dest, None, "the default sink is standard output");
    assert_eq!(map, IdentityMap::Subordinate);
    assert_eq!(clamp, None, "an unclamped export records real times");
}

#[test]
fn export_rootfs_refuses_every_launch_option_and_a_command() {
    // The export vocabulary is closed by exhaustion, so a flag added to a
    // launch later is refused here without anyone remembering to add it.
    for flag in [
        "--rootfs",
        "--restrict",
        "--share-net",
        "--provision-tar",
        "--profile",
        "--bind",
        "--remove-rootfs",
    ] {
        let error = parse_error(&["--export-rootfs", "/roots/a", flag]);
        assert!(
            error.contains(flag) && error.contains("--export-rootfs"),
            "the error should name both flags, got {error:?}",
        );
    }
    let error = parse_error(&["--export-rootfs", "/roots/a", "/bin/true"]);
    assert!(error.contains("/bin/true"), "{error}");
}

#[test]
fn a_debian_source_date_epoch_is_a_timestamp_named_by_its_own_flag() {
    let options = run_options(&[
        "--rootfs",
        "/roots/trixie",
        "--provision-debian",
        "trixie",
        "--debian-source-date-epoch",
        "1700000000",
    ]);
    assert_eq!(options.debian_source_date_epoch, Some(1_700_000_000));
    let options = run_options(&[
        "--rootfs",
        "/roots/trixie",
        "--provision-debian",
        "trixie",
        "--debian-source-date-epoch=1700000000",
    ]);
    assert_eq!(options.debian_source_date_epoch, Some(1_700_000_000));

    // The parse is the one --clamp-mtime uses, and the error names the flag
    // it was given to rather than the other one.
    let error = parse_error(&[
        "--rootfs",
        "/roots/trixie",
        "--provision-debian",
        "trixie",
        "--debian-source-date-epoch",
        "yesterday",
    ]);
    assert!(
        error.contains("--debian-source-date-epoch") && !error.contains("--clamp-mtime"),
        "{error}",
    );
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
fn an_alpine_source_date_epoch_is_a_timestamp_named_by_its_own_flag() {
    let options = run_options(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-source-date-epoch",
        "1700000000",
    ]);
    assert_eq!(options.alpine_source_date_epoch, Some(1_700_000_000));
    let error = parse_error(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-source-date-epoch",
        "yesterday",
    ]);
    assert!(error.contains("--alpine-source-date-epoch"), "{error}");
}

#[test]
fn export_rootfs_requires_a_source_and_a_well_formed_ceiling() {
    assert!(parse_args(&["--export-rootfs"]).is_err());
    // An empty source is what an unset variable expands to, refused as a
    // removal's and a listing's empty tree is, in either form.
    for args in [["--export-rootfs", ""].as_slice(), &["--export-rootfs="]] {
        let error = parse_error(args);
        assert!(error.contains("an empty value"), "{args:?}: {error}");
    }
    assert!(parse_args(&["--export-rootfs", "/roots/a", "--export-to"]).is_err());
    for bad in ["yesterday", "1.5", ""] {
        assert!(
            parse_args(&["--export-rootfs", "/roots/a", "--clamp-mtime", bad]).is_err(),
            "{bad:?} must be refused as a timestamp",
        );
    }
    // The ceiling is a plain instant, so one before the epoch is a value
    // rather than an error.
    let (_, _, _, clamp) = parse_export_args(&["--export-rootfs", "/roots/a", "--clamp-mtime=-1"]);
    assert_eq!(clamp, Some(-1));
}

#[test]
fn export_rootfs_still_answers_help_and_version() {
    assert!(matches!(
        parse_args(&["--export-rootfs", "/roots/a", "--help"]),
        Ok(Invocation::Help)
    ));
    assert!(matches!(
        parse_args(&["--export-rootfs", "/roots/a", "--version"]),
        Ok(Invocation::Version)
    ));
}

#[test]
fn remove_rootfs_still_answers_help_and_version() {
    assert!(matches!(
        parse_args(&["--remove-rootfs", "/roots/a", "--help"]),
        Ok(Invocation::Help)
    ));
    assert!(matches!(
        parse_args(&["--remove-rootfs", "/roots/a", "--version"]),
        Ok(Invocation::Version)
    ));
}

#[test]
fn rlimit_parses_a_shared_and_a_split_value() {
    let (resource, soft, hard) = parse_rlimit("processes=64").unwrap();
    assert_eq!(resource, Resource::Processes);
    assert_eq!(soft, Limit::of(64));
    assert_eq!(
        hard,
        Limit::of(64),
        "an omitted hard limit repeats the soft"
    );

    let (resource, soft, hard) = parse_rlimit("cpu-time=10:unlimited").unwrap();
    assert_eq!(resource, Resource::CpuTime);
    assert_eq!(soft, Limit::of(10));
    assert_eq!(hard, Limit::UNLIMITED);
}

#[test]
fn rlimit_rejects_bad_input() {
    for bad in ["processes", "nonsense=1", "processes=x", "processes=1:x"] {
        assert!(parse_rlimit(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn rlimit_names_the_resources_it_accepts() {
    // The list comes from the library's own `Deserialize`, so it stays
    // correct as resources are added rather than being restated here.
    let error = parse_rlimit("nonsense=1").unwrap_err();
    assert!(error.contains("address-space"), "{error}");
    assert!(error.contains("stack"), "{error}");
}

#[test]
fn identity_map_parses_the_unit_and_range_forms() {
    assert!(matches!(
        parse_identity_map("--identity-map", "single").unwrap(),
        IdentityMap::Single
    ));
    assert!(matches!(
        parse_identity_map("--identity-map", "subordinate").unwrap(),
        IdentityMap::Subordinate
    ));
    let map =
        parse_identity_map("--identity-map", "uid=0:1000:1,1:100000:65536 gid=0:1000:1").unwrap();
    match map {
        IdentityMap::Ranges { uid, gid, .. } => {
            assert_eq!(uid.len(), 2);
            assert_eq!(
                uid[1],
                IdRange {
                    inside: 1,
                    outside: 100_000,
                    count: 65_536
                }
            );
            assert_eq!(gid.len(), 1);
        }
        other => panic!("expected an explicit range map, got {other:?}"),
    }
}

#[test]
fn identity_map_rejects_a_half_specified_range() {
    // Both extent lists are required: a map missing one cannot be written.
    assert!(parse_identity_map("--identity-map", "uid=0:1000:1").is_err());
    assert!(parse_identity_map("--identity-map", "nonsense").is_err());
    assert!(parse_identity_map("--identity-map", "uid=0:1000").is_err());
}

#[test]
fn run_as_parses_ids_and_groups() {
    let identity = parse_run_as("250:250").unwrap();
    assert_eq!(identity, Identity::new(250, 250));
    let with_groups = parse_run_as("250:250:10,20").unwrap();
    assert_eq!(with_groups, Identity::new(250, 250).groups([10, 20]));
    for bad in ["", "250", "250:", "x:1", "250:250:x"] {
        assert!(parse_run_as(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn present_as_takes_ids_or_own() {
    let presented = |value: &str| {
        run_options(&["--rootfs", "/r", "--present-as", value, "--", "/bin/true"]).present_as
    };
    assert_eq!(
        presented("1000:100"),
        Some(PresentedIdentity::ids(1000, 100))
    );
    assert_eq!(presented("own"), Some(PresentedIdentity::Own));
    let error = parse_error(&["--rootfs", "/r", "--present-as", "root", "--", "/bin/true"]);
    assert!(
        error.contains("--present-as") && error.contains("UID:GID"),
        "{error}"
    );
}

#[test]
fn present_as_cannot_be_used_with_restrict() {
    let error = parse_error(&["--restrict", "--present-as", "own", "--", "/bin/true"]);
    assert!(
        error.contains("--present-as cannot be used with --restrict"),
        "{error}"
    );
}

#[test]
fn raw_mount_parses_its_fields() {
    let mount = parse_raw_mount("target=/sys fstype=sysfs flags=0xE").unwrap();
    assert_eq!(mount.get_target(), Path::new("/sys"));
    assert_eq!(mount.get_fstype(), Some("sysfs"));
    assert_eq!(mount.get_flags(), 0xE);
    assert_eq!(mount.get_source(), None);
    // A target is the one required field, and an unknown field is named.
    assert!(parse_raw_mount("fstype=sysfs").is_err());
    assert!(parse_raw_mount("target=/sys nonsense=1").is_err());
}

#[test]
fn repository_requires_a_suite_and_orders_its_mirrors() {
    let repository = parse_repository(
        "suite=trixie mirror=file:///srv/pool mirror-fallback=file:///srv/snapshot \
             components=main,contrib trust-unsigned name=local",
    )
    .unwrap();
    let rendered = format!("{repository:?}");
    assert!(rendered.contains("file:///srv/pool"), "{rendered}");
    assert!(rendered.contains("trust: Unsigned"), "{rendered}");
    assert!(parse_repository("mirror=file:///srv/pool").is_err());
}

#[test]
fn a_snapshot_backstop_is_tried_after_the_others_and_needs_a_primary() {
    let repository = parse_repository(
        "suite=trixie mirror=file:///srv/live snapshot-fallback=file:///srv/snapshot \
             mirror-fallback=file:///srv/other trust-unsigned",
    )
    .unwrap();
    let rendered = format!("{repository:?}");
    assert!(
        rendered.contains(
            "mirrors: [\"file:///srv/live\", \"file:///srv/other\", \"file:///srv/snapshot\"]"
        ),
        "{rendered}",
    );
    assert!(
        rendered.contains("snapshots: [\"file:///srv/snapshot\"]"),
        "{rendered}"
    );
    let refused =
        parse_repository("suite=trixie snapshot-fallback=file:///srv/snapshot").unwrap_err();
    assert!(refused.contains("snapshot-fallback="), "{refused}");
}

#[test]
fn a_field_that_takes_no_value_refuses_one() {
    // `trust-unsigned=false` reads as the field being present, so a value
    // meaning the opposite turned archive signature verification off. A
    // field with no off state cannot honour one, so it is a usage error.
    for spec in [
        "suite=trixie mirror=file:///srv/pool trust-unsigned=false",
        "suite=trixie mirror=file:///srv/pool allow-stale-release=no",
    ] {
        let error = parse_repository(spec).expect_err("a value on a bare field is refused");
        assert!(error.contains("takes no value"), "{error}");
    }
    // Bare is the spelling, and it still means what it says.
    let repository = parse_repository("suite=trixie mirror=file:///srv/pool trust-unsigned")
        .expect("the bare field parses");
    assert!(format!("{repository:?}").contains("trust: Unsigned"));
}

#[test]
fn priority_parses_the_archive_bands() {
    assert_eq!(parse_priority("required").unwrap(), Priority::Required);
    assert_eq!(parse_priority("optional").unwrap(), Priority::Optional);
    assert!(parse_priority("urgent").is_err());
}

#[test]
fn the_host_root_hides_and_protects_through_the_mount_flags_and_stands_alone() {
    let options = run_options(&[
        "--host-rootfs",
        "--reveal",
        "/var/tmp",
        "--bind",
        "/srv/work",
        "/srv/work",
        "--hide",
        "/srv/work/.env",
        "--read-only",
        "/srv/work/.git/hooks",
        "/bin/true",
    ]);
    assert!(options.host_rootfs);
    assert_eq!(options.reveal, [PathBuf::from("/var/tmp")]);
    // Each takes its place in the one mount sequence, after the bind.
    let [
        Mount::Bind(_),
        Mount::Hide(hide),
        Mount::ReadOnly(read_only),
    ] = &options.mounts[..]
    else {
        panic!(
            "a bind, a hide, then a read-only path: {:?}",
            options.mounts
        );
    };
    assert_eq!(hide.get_target(), Path::new("/srv/work/.env"));
    assert_eq!(read_only.get_target(), Path::new("/srv/work/.git/hooks"));

    // An overlaid tree is mounted at its own path, absolute however it was
    // named, and takes its place in the sequence too.
    let options = run_options(&[
        "--host-rootfs",
        "--overlay-tree",
        "/srv/work",
        "/srv/upper",
        "--overlay-tree",
        "relative",
        "/srv/upper-2",
        "--read-only",
        "/srv/work/.git/hooks",
        "/bin/true",
    ]);
    let [
        Mount::Overlay(tree),
        Mount::Overlay(relative),
        Mount::ReadOnly(_),
    ] = &options.mounts[..]
    else {
        panic!("two overlays, then a read-only path: {:?}", options.mounts);
    };
    assert_eq!(tree.get_target(), Path::new("/srv/work"));
    assert_eq!(tree.get_overlay().get_lowers(), [Path::new("/srv/work")]);
    assert_eq!(
        tree.get_overlay().get_upper(),
        Some(Path::new("/srv/upper"))
    );
    let absolute = std::env::current_dir().unwrap().join("relative");
    assert_eq!(relative.get_target(), absolute);
    assert_eq!(relative.get_overlay().get_lowers(), [absolute]);

    for args in [
        ["--host-rootfs", "--rootfs", "/r", "/bin/true"].as_slice(),
        ["--host-rootfs", "--empty-rootfs", "/bin/true"].as_slice(),
        [
            "--host-rootfs",
            "--overlay-lower",
            "/l",
            "--overlay-upper",
            "/u",
            "/bin/true",
        ]
        .as_slice(),
    ] {
        let error = parse_error(args);
        assert!(error.contains("are alternatives"), "{args:?}: {error}");
    }
    for flag in ["--host-rootfs", "--hide", "--read-only", "--reveal"] {
        let mut args = vec!["--restrict", "--landlock-ro", "/usr", flag];
        if flag != "--host-rootfs" {
            args.push("/srv");
        }
        args.push("/bin/true");
        let error = parse_error(&args);
        assert!(
            error.contains(&format!("{flag} cannot be used with --restrict")),
            "{args:?}: {error}"
        );
    }
}

#[test]
fn cgroup_limits_without_a_parent_are_refused_unless_they_are_not_required() {
    let options = run_options(&["--empty-rootfs", "--cgroup", "pids-max=8", "/bin/true"]);
    assert_eq!(options.cgroup_required, None);
    let options = run_options(&[
        "--empty-rootfs",
        "--cgroup",
        "pids-max=8",
        "--no-cgroup-required",
        "/bin/true",
    ]);
    assert_eq!(options.cgroup_required, Some(false));
    let options = run_options(&[
        "--empty-rootfs",
        "--no-cgroup-required",
        "--cgroup-required",
        "/bin/true",
    ]);
    assert_eq!(options.cgroup_required, Some(true), "the last flag wins");

    let unparented = |required: bool| {
        Cage::builder()
            .empty_rootfs()
            .command("/bin/true")
            .cgroup_limit(CgroupLimit::PidsMax(8))
            .cgroup_required(required)
            .build()
    };
    assert!(unparented(true).is_err(), "required limits need a parent");
    let inputs = unparented(false)
        .expect("limits not required build without a parent")
        .resolved_inputs();
    assert!(
        matches!(inputs.cgroup, Some(ResolvedCgroup::NotApplied { .. })),
        "{inputs:?}"
    );
}

#[test]
fn the_unix_socket_restriction_and_its_grants_reach_both_builders() {
    let options = run_options(&[
        "--host-rootfs",
        "--no-landlock-resolve-unix",
        "--landlock-unix",
        "/run/egress",
        "/bin/true",
    ]);
    assert_eq!(options.landlock_resolve_unix, Some(false));
    assert_eq!(
        options.landlock,
        [(PathBuf::from("/run/egress"), FsAccess::RESOLVE_UNIX)]
    );
    // A socket grant alone does not count as a restriction's confinement.
    let error = parse_error(&[
        "--restrict",
        "--landlock-resolve-unix",
        "--landlock-unix",
        "/run/egress",
        "/bin/true",
    ]);
    assert!(error.contains("requires at least one grant"), "{error}");
}

#[test]
fn an_empty_root_is_composed_by_the_mount_flags_and_stands_alone() {
    let options = run_options(&[
        "--empty-rootfs",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "/bin/true",
    ]);
    assert!(options.empty_rootfs);
    // The link takes its place in the one mount sequence, after the bind.
    let [Mount::Bind(_), Mount::Symlink(link)] = &options.mounts[..] else {
        panic!("a bind then a link: {:?}", options.mounts);
    };
    assert_eq!(link.get_target(), Path::new("usr/bin"));
    assert_eq!(link.get_path(), Path::new("/bin"));

    for args in [
        ["--empty-rootfs", "--rootfs", "/r", "/bin/true"].as_slice(),
        [
            "--empty-rootfs",
            "--overlay-lower",
            "/l",
            "--overlay-upper",
            "/u",
            "/bin/true",
        ]
        .as_slice(),
    ] {
        let error = parse_error(args);
        assert!(error.contains("are alternatives"), "{args:?}: {error}");
    }
    for (args, flag) in [
        (
            [
                "--restrict",
                "--empty-rootfs",
                "--landlock-ro",
                "/usr",
                "/bin/true",
            ]
            .as_slice(),
            "--empty-rootfs",
        ),
        (
            [
                "--restrict",
                "--symlink",
                "a",
                "/b",
                "--landlock-ro",
                "/usr",
                "/bin/true",
            ]
            .as_slice(),
            "--symlink",
        ),
    ] {
        let error = parse_error(args);
        assert!(
            error.contains(flag) && error.contains("--restrict"),
            "{error}"
        );
    }
}

#[test]
fn an_overlay_root_needs_a_lower_and_an_upper() {
    let args = |items: &[&str]| {
        items
            .iter()
            .map(|item| OsString::from(*item))
            .collect::<Vec<_>>()
            .into_iter()
    };
    assert!(parse(args(&["--overlay-upper", "/tmp/up", "/bin/true"])).is_err());
    assert!(parse(args(&["--overlay-lower", "/tmp/low", "/bin/true"])).is_err());
    // A plain rootfs and an overlay root are alternatives, not a pair.
    assert!(
        parse(args(&[
            "--rootfs",
            "/tmp/root",
            "--overlay-lower",
            "/tmp/low",
            "--overlay-upper",
            "/tmp/up",
            "/bin/true",
        ]))
        .is_err()
    );
    assert!(
        parse(args(&[
            "--overlay-lower",
            "/tmp/low",
            "--overlay-upper",
            "/tmp/up",
            "/bin/true",
        ]))
        .is_ok()
    );
}

#[test]
fn seconds_parse() {
    let parsed = parse_seconds("--timeout", OsStr::new("1.5")).unwrap();
    assert_eq!(parsed, Duration::from_millis(1500));
}

#[test]
fn seconds_reject_bad_values() {
    // Includes values that are finite and positive but too large for a
    // Duration; these must be a usage error, not a panic.
    // A positive value below a nanosecond rounds to no time at all.
    for bad in ["", "abc", "0", "-1", "nan", "inf", "1e300", "1e-10"] {
        assert!(
            parse_seconds("--timeout", OsStr::new(bad)).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn cidr_rejects_an_out_of_range_prefix() {
    let (addr, len) = parse_cidr("10.0.2.0/24").unwrap();
    assert_eq!(addr, Ipv4Addr::new(10, 0, 2, 0));
    assert_eq!(len, 24);
    // A prefix past /32 is a usage error caught at parse time, not deferred
    // to the library's build-time rejection.
    for bad in ["10.0.2.0/33", "10.0.2.0/255"] {
        assert!(parse_cidr(bad).is_err(), "{bad:?} must be rejected");
    }
}

/// The syscall number for a name on the host, for test expectations.
fn sysno(name: &str) -> i64 {
    resolve_syscall_name("--test", name).expect("a known syscall name")
}

#[test]
fn seccomp_names_resolve_and_accumulate() {
    let mut target = Vec::new();
    parse_seccomp_names("--seccomp-allow", "read, write ,exit_group", &mut target).unwrap();
    assert_eq!(
        target,
        vec![sysno("read"), sysno("write"), sysno("exit_group")]
    );
    parse_seccomp_names("--seccomp-allow", "ioctl", &mut target).unwrap();
    assert_eq!(target.last(), Some(&sysno("ioctl")));
}

#[test]
fn a_syscall_list_naming_none_is_refused() {
    // What an unset variable expands to asks for a policy and names
    // nothing in it, so it is refused rather than read as no flag at all,
    // which would launch without the filter or under a profile's instead.
    for flag in ["--seccomp-allow", "--seccomp-deny"] {
        for value in ["", ",", " , "] {
            let error = parse_error(&["--empty-rootfs", flag, value, "/bin/true"]);
            assert!(
                error.contains("requires at least one syscall name"),
                "{flag} {value:?}: {error}",
            );
        }
    }
}

#[test]
fn seccomp_rule_parses_a_simple_condition() {
    let (syscall, conditions) = parse_seccomp_rule(
        "--seccomp-allow-rule",
        "ioctl arg=1 len=dword op=eq value=0x5413",
    )
    .unwrap();
    assert_eq!(syscall, sysno("ioctl"));
    assert_eq!(conditions, vec![SeccompArg::eq_dword(1, 0x5413)]);
}

#[test]
fn seccomp_rule_parses_masked_eq_and_decimal() {
    let (syscall, conditions) = parse_seccomp_rule(
        "--seccomp-allow-rule",
        "clone arg=0 len=qword op=masked-eq value=0 mask=268435456",
    )
    .unwrap();
    assert_eq!(syscall, sysno("clone"));
    assert_eq!(
        conditions,
        vec![SeccompArg::masked_eq_qword(0, 0x1000_0000, 0)]
    );
}

#[test]
fn seccomp_rule_parses_anded_conditions() {
    let (_, conditions) = parse_seccomp_rule(
        "--seccomp-deny-rule",
        "socket arg=0 len=dword op=eq value=2, arg=1 len=dword op=eq value=1",
    )
    .unwrap();
    assert_eq!(
        conditions,
        vec![SeccompArg::eq_dword(0, 2), SeccompArg::eq_dword(1, 1)]
    );
}

#[test]
fn seccomp_rule_without_conditions_lists_the_syscall() {
    let (syscall, conditions) = parse_seccomp_rule("--seccomp-deny-rule", "ptrace").unwrap();
    assert_eq!(syscall, sysno("ptrace"));
    assert!(conditions.is_empty());
}

#[test]
fn seccomp_rule_rejects_malformed_conditions() {
    let cases = [
        ("ioctl arg=1 op=eq value=1", "len"),     // missing width
        ("ioctl len=dword op=eq value=1", "arg"), // missing index
        ("ioctl arg=1 len=dword value=1", "op"),  // missing op
        ("ioctl arg=1 len=dword op=eq", "value"), // missing value
        ("ioctl arg=1 len=dword op=eq value=1 mask=3", "masked-eq"), // stray mask
        ("clone arg=0 len=qword op=masked-eq value=0", "mask"), // masked-eq needs mask
        ("ioctl arg=9 len=dword op=eq value=1", "0 through 5"), // bad index
        ("ioctl arg=1 len=word op=eq value=1", "dword"), // bad width
        ("ioctl arg=1 len=dword op=lol value=1", "op must be"), // bad op
        ("ioctl arg=1 len=dword op=eq value=xyz", "number"), // bad value
        ("ioctl arg=1 len=dword eq value=1", "key=value"), // bare token
        (
            "ioctl arg=1 len=dword op=eq value=1 extra=2",
            "unknown condition key",
        ),
        ("nope arg=1 len=dword op=eq value=1", "unknown syscall"),
    ];
    for (input, needle) in cases {
        let err = parse_seccomp_rule("--seccomp-allow-rule", input)
            .expect_err(&format!("{input:?} must be rejected"));
        assert!(
            err.contains(needle),
            "error {err:?} for {input:?} should mention {needle:?}"
        );
    }
}

#[test]
fn u64_literals_accept_decimal_and_hex() {
    assert_eq!(parse_u64_literal("--f", "value", "42").unwrap(), 42);
    assert_eq!(parse_u64_literal("--f", "value", "0x2a").unwrap(), 42);
    assert_eq!(parse_u64_literal("--f", "value", "0X2A").unwrap(), 42);
    assert!(parse_u64_literal("--f", "value", "").is_err());
    assert!(parse_u64_literal("--f", "value", "0xzz").is_err());
}

#[test]
fn assemble_seccomp_reconciles_the_flags() {
    // Nothing given: no policy.
    assert!(
        assemble_seccomp(false, vec![], vec![], vec![], vec![])
            .unwrap()
            .is_none()
    );
    // Curated alone is the roster, and beside a deny side extends it.
    let curated = |policy: Option<SeccompPolicy>| match policy {
        Some(SeccompPolicy::Rules(rules)) => format!("{rules:?}"),
        other => panic!("expected rules, got {other:?}"),
    };
    assert_eq!(
        curated(assemble_seccomp(true, vec![], vec![], vec![], vec![]).unwrap()),
        format!("{:?}", SeccompRules::curated()),
    );
    let condition = SeccompArg::eq_dword(0, 2);
    assert_eq!(
        curated(
            assemble_seccomp(
                true,
                vec![],
                vec![sysno("acct")],
                vec![],
                vec![(sysno("socket"), vec![condition])],
            )
            .unwrap()
        ),
        format!(
            "{:?}",
            SeccompRules::curated()
                .rule(sysno("acct"), [])
                .rule(sysno("socket"), [condition])
        ),
    );
    // An allow side (bare plus a rule) yields Rules.
    assert!(matches!(
        assemble_seccomp(
            false,
            vec![sysno("read")],
            vec![],
            vec![(sysno("ioctl"), vec![SeccompArg::eq_dword(1, 0x5413)])],
            vec![],
        )
        .unwrap(),
        Some(SeccompPolicy::Rules(_))
    ));
}

#[test]
fn assemble_seccomp_rejects_contradictions() {
    // The curated roster is a deny side, which an allow side cannot
    // extend.
    assert!(
        assemble_seccomp(true, vec![sysno("read")], vec![], vec![], vec![])
            .unwrap_err()
            .contains("curated")
    );
    // An allow side and a deny side cannot be combined.
    assert!(
        assemble_seccomp(
            false,
            vec![sysno("read")],
            vec![sysno("write")],
            vec![],
            vec![]
        )
        .unwrap_err()
        .contains("cannot be combined")
    );
}

#[test]
fn seccomp_flags_flow_through_parse() {
    let args = [
        "--restrict",
        "--seccomp-deny-rule",
        "write arg=0 len=dword op=eq value=1",
        "--",
        "/bin/echo",
        "hi",
    ]
    .into_iter()
    .map(OsString::from);
    let parsed = parse(args).expect("a valid command line");
    match parsed {
        Invocation::Run(options) => {
            assert!(matches!(options.seccomp, Some(SeccompPolicy::Rules(_))));
        }
        _ => panic!("expected a run invocation"),
    }
}

#[test]
fn seccomp_errnos_join_a_policy_or_make_one() {
    // By name in any case, or by number.
    assert_eq!(
        parse_seccomp_errno("--seccomp-errno", "clone3=enosys"),
        Ok((sysno("clone3"), 38)),
    );
    assert_eq!(
        parse_seccomp_errno("--seccomp-errno", "clone3=38"),
        Ok((sysno("clone3"), 38)),
    );
    for bad in ["clone3", "clone3=ENOPE", "nosuchcall=ENOSYS"] {
        assert!(
            parse_seccomp_errno("--seccomp-errno", bad).is_err(),
            "{bad}"
        );
    }
    // Only an errno a failed syscall can report. Zero answers a call with a
    // success it never performed, so `getpid=0` reports pid 0 and
    // `clone3=0` tells the parent it is the child; past 4095 the C library
    // reads the result as a value rather than a failure.
    for out_of_range in ["clone3=0", "getpid=4096", "getpid=65535", "getpid=-1"] {
        let error = parse_seccomp_errno("--seccomp-errno", out_of_range).expect_err(out_of_range);
        assert!(error.contains("1 to 4095"), "{out_of_range}: {error}");
    }
    assert_eq!(
        parse_seccomp_errno("--seccomp-errno", "getpid=4095"),
        Ok((sysno("getpid"), 4095)),
    );

    // An errno alone is a restriction's whole grant, so it is accepted.
    let alone = run_options(&[
        "--restrict",
        "--seccomp-errno",
        "clone3=ENOSYS",
        "/bin/true",
    ]);
    assert_eq!(alone.seccomp_errno, [(sysno("clone3"), 38)]);
    // Beside the curated roster it joins the roster, which it extends as
    // a deny flag would.
    let beside = run_options(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--seccomp-errno",
        "io_uring_setup=ENOSYS",
        "/bin/true",
    ]);
    assert!(matches!(beside.seccomp, Some(SeccompPolicy::Rules(_))));
    assert_eq!(beside.seccomp_errno, [(sysno("io_uring_setup"), 38)]);
}

#[test]
fn an_errno_parses_exactly_where_the_library_builds_it() {
    // A usage error at parse is the library's own refusal at build, met
    // earlier: both read the range through the library, at each of its
    // edges.
    for errno in [0, 1, 4095, 4096, u16::MAX] {
        let parsed = parse_seccomp_errno("--seccomp-errno", &format!("getpid={errno}"));
        let built = Restriction::builder()
            .command("/bin/true")
            .seccomp(SeccompPolicy::Rules(
                SeccompRules::denying([]).errno_for(sysno("getpid"), errno),
            ))
            .build();
        assert_eq!(parsed.is_ok(), built.is_ok(), "errno {errno}");
    }
}

/// The rules a composed policy holds, rendered for comparison.
fn rules_of(policy: Option<SeccompPolicy>) -> String {
    match policy {
        Some(SeccompPolicy::Rules(rules)) => format!("{rules:?}"),
        Some(_) => panic!("the policy is not a rule set"),
        None => panic!("no policy was composed"),
    }
}

#[test]
fn a_seccomp_errno_joins_whichever_policy_stands() {
    let errno = || Joining {
        errnos: vec![(sysno("clone3"), 38)],
        ..Joining::default()
    };
    let allow = || SeccompRules::allowing([sysno("read")]);
    let deny = || SeccompRules::denying([sysno("ptrace")]);

    // With no other policy, the errnos make a deny side of their own.
    assert_eq!(
        rules_of(compose_seccomp(None, errno(), None).unwrap()),
        format!(
            "{:?}",
            SeccompRules::denying([]).errno_for(sysno("clone3"), 38)
        ),
    );
    // Beside the flags' own side, they join it.
    assert_eq!(
        rules_of(compose_seccomp(Some(SeccompPolicy::Rules(allow())), errno(), None).unwrap()),
        format!("{:?}", allow().errno_for(sysno("clone3"), 38)),
    );
    // Beside a profile's allow-list, and no allow or deny flag, they join
    // the profile's list rather than replacing it with a deny side that
    // refuses only what they name. The list is the confinement.
    let profile = SeccompPolicy::Rules(allow());
    assert_eq!(
        rules_of(compose_seccomp(None, errno(), Some(&profile)).unwrap()),
        format!("{:?}", allow().errno_for(sysno("clone3"), 38)),
    );
    // A side the flags assemble replaces the profile's, as any flag beside
    // a profile overrides it, and the errnos join that side.
    assert_eq!(
        rules_of(
            compose_seccomp(Some(SeccompPolicy::Rules(deny())), errno(), Some(&profile)).unwrap()
        ),
        format!("{:?}", deny().errno_for(sysno("clone3"), 38)),
    );
    // A profile's curated roster is a rule set like any other, and the
    // errnos join it.
    let curated = SeccompPolicy::Rules(SeccompRules::curated());
    assert_eq!(
        rules_of(compose_seccomp(None, errno(), Some(&curated)).unwrap()),
        format!(
            "{:?}",
            SeccompRules::curated().errno_for(sysno("clone3"), 38)
        ),
    );
    // Without errnos, the flags' policy stands as it is, and with no flag
    // at all the profile's is left in place.
    assert!(
        compose_seccomp(None, Joining::default(), Some(&profile))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_seccomp_relaxation_joins_the_curated_roster_that_stands() {
    let relax = || Joining {
        relaxed: vec![sysno("ptrace")],
        ..Joining::default()
    };
    let relaxed = format!("{:?}", SeccompRules::curated().relax(sysno("ptrace")));
    // The flags' roster, and a profile's.
    let curated = SeccompPolicy::Rules(SeccompRules::curated());
    assert_eq!(
        rules_of(compose_seccomp(Some(curated.clone()), relax(), None).unwrap()),
        relaxed
    );
    assert_eq!(
        rules_of(compose_seccomp(None, relax(), Some(&curated)).unwrap()),
        relaxed
    );
    // With no roster at all there is nothing to relax.
    let err = compose_seccomp(None, relax(), None).unwrap_err();
    assert!(err.contains("--seccomp curated"), "{err}");
    // On the command line it parses as the other name lists do.
    let options = parse_run(&[
        "--rootfs",
        "/r",
        "--seccomp",
        "curated",
        "--seccomp-relax",
        "ptrace,unshare",
        "/bin/true",
    ])
    .expect("the flags parse");
    assert_eq!(options.seccomp_relax, [sysno("ptrace"), sysno("unshare")]);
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
fn landlock_scopes_parse_as_a_list() {
    let options = run_options(&[
        "--rootfs",
        "/srv/rootfs",
        "--landlock-scope",
        "signal,abstract-unix-socket",
        "/bin/true",
    ]);
    assert_eq!(
        options.landlock_scope,
        Some(vec![
            LandlockScope::Signal,
            LandlockScope::AbstractUnixSocket
        ]),
    );
    // An empty list is no scope, which a restriction needs to opt out.
    let options = run_options(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--landlock-scope",
        "",
        "/bin/true",
    ]);
    assert_eq!(options.landlock_scope, Some(Vec::new()));
    assert!(parse_error(&["--landlock-scope", "signals", "/bin/true"]).contains("signals"));
}

/// Parses a command line, expecting a run invocation.
fn parse_run(args: &[&str]) -> Result<Options, String> {
    match parse(args.iter().map(|arg| OsString::from(*arg)))? {
        Invocation::Run(options) => Ok(*options),
        _ => panic!("expected a run invocation"),
    }
}

/// The stack the `--netstack-*` flags in `options` compose with no
/// profile beneath them.
fn flags_stack(options: &Options) -> Result<NetStack, NetStackError> {
    netstack_builder(options, NetStack::builder()).build()
}

#[test]
fn profile_flags_set_the_trust_mode() {
    // --profile loads fully trusted.
    let options = parse_run(&["--profile", "/p.toml", "/bin/true"]).expect("a valid command line");
    assert_eq!(options.profile.as_deref(), Some(Path::new("/p.toml")));
    assert!(!options.profile_restricted);

    // --restricted-profile loads under the restricted policy.
    let options =
        parse_run(&["--restricted-profile", "/p.toml", "/bin/true"]).expect("a valid command line");
    assert_eq!(options.profile.as_deref(), Some(Path::new("/p.toml")));
    assert!(options.profile_restricted);

    // The two are mutually exclusive.
    assert!(parse_run(&["--profile", "/a", "--restricted-profile", "/b", "/bin/true"]).is_err());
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
fn a_forward_listens_on_a_loopback_port_of_the_isolated_network() {
    let options = parse_run(&[
        "--rootfs",
        "/r",
        "--forward-loopback",
        "4100",
        "/run/egress.sock",
        "--forward-loopback",
        "[::1]:80",
        "127.0.0.1:8080",
        "/bin/true",
    ])
    .expect("two forwards");
    assert_eq!(
        options.forwards,
        vec![
            (
                "127.0.0.1:4100".parse().unwrap(),
                forward::Target::Unix(PathBuf::from("/run/egress.sock")),
            ),
            (
                "[::1]:80".parse().unwrap(),
                forward::Target::Tcp("127.0.0.1:8080".parse().unwrap()),
            ),
        ]
    );
    for (args, expected) in [
        (
            &["--forward-loopback", "10.0.0.1:80", "/s"][..],
            "is not a loopback address",
        ),
        (&["--forward-loopback", "0", "/s"], "must not be 0"),
        (
            &["--forward-loopback", "80", "relative.sock"],
            "absolute path",
        ),
        (
            &["--share-net", "--forward-loopback", "80", "/s"],
            "--forward-loopback cannot be used with --share-net",
        ),
        (
            &["--deny-net", "--forward-loopback", "80", "/s"],
            "--forward-loopback cannot be used with --deny-net",
        ),
    ] {
        let mut full = vec!["--rootfs", "/r"];
        full.extend_from_slice(args);
        full.push("/bin/true");
        let err = parse_error(&full);
        assert!(err.contains(expected), "{args:?}: {err}");
    }
    let err = parse_error(&[
        "--restrict",
        "--landlock-ro",
        "/",
        "--forward-loopback",
        "80",
        "/s",
        "/bin/true",
    ]);
    assert!(
        err.contains("--forward-loopback cannot be used with --restrict"),
        "{err}"
    );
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
fn a_published_host_side_is_an_address_or_a_loopback_port() {
    // A bare port stays on loopback, the address that reaches least; any
    // wider exposure is written out.
    assert_eq!(
        parse_host_address("--netstack-publish", "8080").expect("a bare port"),
        "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
    );
    assert_eq!(
        parse_host_address("--netstack-publish", "0.0.0.0:8080").expect("an explicit wildcard"),
        "0.0.0.0:8080".parse::<SocketAddr>().unwrap(),
    );
    assert!(
        parse_host_address("--netstack-publish", "::1:8080").is_err(),
        "IPv6 needs brackets"
    );
    assert!(
        parse_host_address("--netstack-publish", "localhost:8080").is_err(),
        "no name lookup"
    );
    let err = parse_run(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-publish",
        "8080",
        "/bin/true",
    ])
    .err()
    .expect("the flag takes a host and a guest port");
    assert!(err.contains("--netstack-publish"), "{err}");
    // Port 0 asks the kernel for a free port on the host side, and means
    // nothing on the guest's: refused here, it is a usage error rather than
    // a stack that cannot be built.
    let err = parse_run(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-publish",
        "0",
        "0",
        "/bin/true",
    ])
    .err()
    .expect("a guest port of 0 is refused");
    assert!(
        err.contains("--netstack-publish") && err.contains("guest port"),
        "{err}"
    );
    assert!(
        parse_run(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-publish",
            "0",
            "80",
            "/bin/true"
        ])
        .is_ok()
    );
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
fn netstack_cidr_and_mtu_reject_bad_values() {
    assert!(
        parse_cidr("10.0.2.0").is_err(),
        "a CIDR needs a prefix length"
    );
    assert!(parse_cidr("not-an-ip/24").is_err());
    assert!(parse_cidr("10.0.2.0/schwa").is_err());
    parse_cidr("10.0.2.0/24").expect("a well-formed CIDR parses");
    assert!(parse_mtu("70000").is_err(), "an MTU must fit a u16");
    parse_mtu("1500").expect("a valid MTU parses");

    assert!(
        parse_cidr6("fd00::").is_err(),
        "a CIDR needs a prefix length"
    );
    assert!(
        parse_cidr6("10.0.2.0/24").is_err(),
        "that is not an IPv6 address"
    );
    assert!(parse_cidr6("fd00::/schwa").is_err());
    assert!(
        parse_cidr6("fd00::/129").is_err(),
        "129 is past the ceiling"
    );
    parse_cidr6("fd00::/64").expect("a well-formed CIDR parses");
}

#[test]
fn netstack_conflicts_with_share_net() {
    let err = parse_run(&["--rootfs", "/r", "--netstack", "--share-net", "/bin/true"])
        .err()
        .expect("sharing the host network contradicts the native stack");
    assert!(err.contains("--share-net"), "{err}");
}

#[test]
fn nameserver_takes_addresses_in_order() {
    let options = run_options(&[
        "--rootfs",
        "/r",
        "--nameserver",
        "192.0.2.53",
        "--nameserver",
        "2001:db8::53",
        "/bin/true",
    ]);
    assert_eq!(
        options.nameservers,
        [
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse().unwrap()
        ],
    );
    let err = parse_run(&["--rootfs", "/r", "--nameserver", "ns.example", "/bin/true"])
        .err()
        .expect("a name is no address");
    assert!(
        err.contains("IP address") && err.contains("ns.example"),
        "{err}"
    );
}

#[test]
fn the_nameserver_flags_reach_the_stack() {
    assert_eq!(
        parse_upstream("--netstack-upstream", "127.0.0.53").unwrap(),
        "127.0.0.53:53".parse::<SocketAddr>().unwrap(),
        "a bare address is asked on port 53",
    );
    assert_eq!(
        parse_upstream("--netstack-upstream", "[::1]:5353").unwrap(),
        "[::1]:5353".parse::<SocketAddr>().unwrap(),
    );
    // An IPv6 address and a port need the brackets: without them, the
    // value is an address of its own.
    assert_eq!(
        parse_upstream("--netstack-upstream", "::1:5353").unwrap(),
        "[::1:5353]:53".parse::<SocketAddr>().unwrap(),
    );
    for value in ["resolver.example", "[::1]", "127.0.0.1:"] {
        let err = parse_upstream("--netstack-upstream", value).unwrap_err();
        assert!(err.contains("ADDRESS:PORT"), "{err}");
    }

    let options = run_options(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-upstream",
        "192.0.2.53",
        "/bin/true",
    ]);
    flags_stack(&options).expect("a stack asking that resolver");
    // The library refuses an upstream for a nameserver turned off, and the
    // flags reach it as they stand.
    let options = run_options(&[
        "--rootfs",
        "/r",
        "--netstack",
        "--netstack-no-nameserver",
        "--netstack-upstream",
        "192.0.2.53",
        "/bin/true",
    ]);
    let err = flags_stack(&options).expect_err("an upstream nothing asks");
    assert!(err.to_string().contains("turned off"), "{err}");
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
fn the_log_flag_reaches_the_launch_and_needs_the_stack() {
    let options = run_options(&["--rootfs", "/r", "--netstack", "--netstack-log", "/x"]);
    assert!(options.netstack_log);
    let err = parse_error(&["--rootfs", "/r", "--netstack-log", "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn netstack_modifiers_require_netstack() {
    let err = parse_run(&["--rootfs", "/r", "--netstack-mtu", "1400", "/bin/true"])
        .err()
        .expect("a sub-flag without --netstack is a usage error");
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn terminal_conflicts_with_a_null_stdin() {
    // A terminal is all three of the command's standard streams, so a
    // stated disposition for one means two different things were asked for.
    // Named here rather than left to the launch, so the message names both
    // flags.
    let err = parse_run(&[
        "--rootfs",
        "/r",
        "--terminal",
        "--stdin",
        "null",
        "/bin/true",
    ])
    .err()
    .expect("a directed stream contradicts a terminal");
    assert!(err.contains("--terminal"), "{err}");
    assert!(err.contains("--stdin"), "{err}");
}

#[test]
fn terminal_conflicts_with_a_null_stdin_under_restrict() {
    // The restriction fallback supports a terminal too, so the same
    // contradiction has to be caught on that path — which returns before
    // the launch checks below it.
    let err = parse_run(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--terminal",
        "--stdin=null",
        "/bin/true",
    ])
    .err()
    .expect("a directed stream contradicts a terminal here too");
    assert!(err.contains("--terminal"), "{err}");
}

#[test]
fn terminal_composes_with_a_restriction_and_with_the_native_stack() {
    // Both are advertised independently, so both compose: a restriction
    // allocates its own pseudoterminal, and a native-stack run takes the
    // pending path and hands the primary over before the command runs.
    parse_run(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--terminal",
        "/bin/true",
    ])
    .expect("a restriction takes a terminal");
    parse_run(&["--rootfs", "/r", "--netstack", "--terminal", "/bin/true"])
        .expect("the native stack takes a terminal");
}

#[test]
fn netstack_conflicts_with_restrict() {
    let err = parse_run(&[
        "--restrict",
        "--netstack",
        "--landlock-ro",
        "/lib",
        "/bin/true",
    ])
    .err()
    .expect("the native stack has no meaning under a restriction");
    assert!(err.contains("--netstack"), "{err}");
}

/// `flag` with a value it accepts, and anything else it needs beside it
/// to parse.
fn given(flag: &Flag) -> Vec<&'static str> {
    let value: &[&'static str] = match flag.long {
        "--kill-after" => return vec!["--timeout", "1", "--kill-after", "1"],
        "--json" => return vec!["--print-resolved", "--json"],
        // A relaxation needs the curated roster it relaxes.
        "--seccomp-relax" => return vec!["--seccomp", "curated", "--seccomp-relax", "ptrace"],
        "--debian-base-priority" => &["required"],
        "--debian-source-date-epoch"
        | "--alpine-source-date-epoch"
        | "--gentoo-max-pointer-age"
        | "--timeout" => &["1"],
        "--debian-identity-map" | "--alpine-identity-map" | "--identity-map" => &["single"],
        "--debian-repository" => &["suite=trixie mirror=file:///srv/pool trust-unsigned"],
        "--alpine-keys" => &["alpine"],
        "--alpine-repository" => &["release=v3.23 keys=alpine"],
        "--raw-mount" => &["target=/sys"],
        "--run-as" => &["1000:1000"],
        "--present-as" => &["own"],
        "--rlimit" => &["open-files=64"],
        "--cgroup" => &["pids-max=8"],
        "--stdin" => &["null"],
        "--forward-loopback" => &["8080", "127.0.0.1:80"],
        "--netstack-cidr" => &["10.0.2.0/24"],
        "--netstack-cidr6" => &["fd00::/64"],
        "--netstack-mtu" => &["1400"],
        "--netstack-host-port" | "--landlock-bind" | "--landlock-connect" => &["80"],
        "--netstack-publish" => &["8080", "80"],
        "--netstack-upstream" | "--nameserver" => &["127.0.0.53"],
        "--netstack-allow" | "--netstack-deny" => &["192.0.2.0/24"],
        "--landlock-scope" => &["signal"],
        "--seccomp" => &["curated"],
        "--seccomp-allow" | "--seccomp-deny" | "--seccomp-allow-rule" | "--seccomp-deny-rule" => {
            &["ptrace"]
        }
        "--seccomp-errno" => &["ptrace=EPERM"],
        "--keep-caps" => &["chown"],
        _ => match flag.arity() {
            Arity::Bare => &[],
            Arity::One => &["/srv/x"],
            Arity::Two => &["/srv/x", "/srv/y"],
        },
    };
    [&[flag.long][..], value].concat()
}

#[test]
fn a_restriction_takes_exactly_the_flags_its_help_lists() {
    // The table's field is the parser's rule and the help's list both, so
    // this holds the two to what a command line actually does: every
    // launch flag, given beside --restrict with a value it accepts, either
    // parses or is refused by name, and the ones that parse are the ones
    // --restrict's entry lists.
    let mut taken = Vec::new();
    for flag in FLAGS.iter().filter(|flag| flag.mode == Mode::Launch) {
        let mut args = vec!["--restrict", "--landlock-ro", "/usr"];
        args.extend(given(flag));
        args.push("/bin/true");
        match parse_args(&args) {
            Ok(Invocation::Run(_)) => taken.push(flag.long),
            Ok(_) => panic!("{args:?} parses as another mode"),
            Err(error) => assert_eq!(
                error,
                format!("{} cannot be used with --restrict", flag.long),
                "{args:?}",
            ),
        }
        assert_eq!(
            taken.last() == Some(&flag.long),
            flag.restriction,
            "{} is taken or refused against what the table says",
            flag.long,
        );
    }
    taken.retain(|flag| *flag != "--restrict");
    assert_eq!(taken, restriction_flags());
    assert!(
        usage().contains(&wrapped(&restriction_flags())),
        "--restrict's entry does not list the flags it takes",
    );
}

#[test]
fn a_restriction_applies_every_flag_it_takes() {
    // The table marks the flags a restriction takes, and the test above
    // holds the parser to it; this holds the launch to the same list. Each
    // flag, given with a value it accepts, changes the restriction the
    // launch builds from the one it builds without it. A flag that states
    // the default changes nothing alone, so it is held to overriding its
    // counterpart instead: its `--no-` form, or for a `--no-` flag the
    // form without it. The five the launch applies around the restriction
    // stay in the options for it.
    let built = |flags: &[&str]| {
        let mut args = vec!["--restrict", "--landlock-ro", "/usr"];
        args.extend(flags);
        args.push("/bin/true");
        let mut options = parse_run(&args).expect("the flags parse");
        let builder = restriction_builder(&mut options).expect("the restriction composes");
        (format!("{builder:?}"), options)
    };
    let (without, _) = built(&[]);
    let mut unseen = Vec::new();
    for flag in FLAGS
        .iter()
        .filter(|flag| flag.restriction && flag.long != "--restrict")
    {
        let (with, options) = built(&given(flag));
        let seen = match flag.long {
            "--terminal" => options.terminal,
            "--print-resolved" => options.print_resolved,
            "--json" => options.json,
            "--events" => options.events.is_some(),
            "--timeout" => options.timeout.is_some(),
            "--kill-after" => options.kill_after == Duration::from_secs(1),
            // Given beside the roster it needs, so held to that rather
            // than to nothing.
            "--seccomp-relax" => with != built(&["--seccomp", "curated"]).0,
            _ if with != without => true,
            long => {
                let counterpart = match long.strip_prefix("--no-") {
                    Some(stated) => format!("--{stated}"),
                    None => format!("--no-{}", &long[2..]),
                };
                FLAGS.iter().any(|flag| flag.long == counterpart) && {
                    let (counterpart_alone, _) = built(&[&counterpart]);
                    let (overridden, _) = built(&[&counterpart, long]);
                    counterpart_alone != without && overridden == without
                }
            }
        };
        if !seen {
            unseen.push(flag.long);
        }
    }
    assert_eq!(
        unseen,
        Vec::<&str>::new(),
        "flags the restriction never sees"
    );
}

#[test]
fn restrict_requires_a_grant() {
    // Without a Landlock or seccomp grant a restriction confines nothing;
    // it is a usage error, not a launch error.
    let err = parse_run(&["--restrict", "/bin/true"])
        .err()
        .expect("a restriction with no grant is rejected");
    assert!(err.contains("at least one grant"), "{err}");
    // A scope is not a grant: it enrolls no path and no port, so the
    // filesystem and the network stay open, and the help says so.
    let err = parse_run(&["--restrict", "--landlock-scope", "signal", "/bin/true"])
        .err()
        .expect("a restriction with only a scope is rejected");
    assert!(err.contains("--landlock-scope alone"), "{err}");
    let help = usage();
    assert!(
        help.contains("--restrict") && help.contains("requires a Landlock"),
        "the help names what a restriction requires",
    );
    // A single grant satisfies it, and so does an errno answer alone.
    parse_run(&["--restrict", "--landlock-ro", "/lib", "/bin/true"])
        .expect("a Landlock grant is enough");
    parse_run(&["--restrict", "--seccomp-errno", "ptrace=EPERM", "/bin/true"])
        .expect("a seccomp errno is enough");
}

#[test]
fn a_session_takes_no_command_and_no_setting_of_one() {
    let options = run_options(&[
        "--serve",
        "/run/user/1000/s.sock",
        "--serve-until-closed",
        "/dev/fd/3",
        "--host-rootfs",
        "--kill-after",
        "3",
        "--chdir",
        "/work",
        "--setenv",
        "A",
        "b",
        "--path-lookup",
    ]);
    assert_eq!(
        options.serve.as_deref(),
        Some(Path::new("/run/user/1000/s.sock"))
    );
    assert_eq!(
        options.serve_until_closed.as_deref(),
        Some(Path::new("/dev/fd/3"))
    );
    assert_eq!(
        options.kill_after,
        Duration::from_secs(3),
        "a session's grace stands alone, without --timeout"
    );

    let serving = ["--serve", "/s.sock", "--host-rootfs"];
    let refused = |extra: &[&str]| {
        let args: Vec<&str> = serving.iter().chain(extra).copied().collect();
        parse_error(&args)
    };
    assert!(
        refused(&["--", "/bin/true"]).contains("--serve takes no command"),
        "a command"
    );
    for (flag, extra) in [
        ("--terminal", &["--terminal"][..]),
        ("--timeout", &["--timeout", "5"]),
        ("--stdin", &["--stdin", "null"]),
        ("--share-pid", &["--share-pid"]),
        ("--print-resolved", &["--print-resolved"]),
    ] {
        let error = refused(extra);
        assert!(
            error.contains(&format!("--serve cannot be used with {flag}")),
            "{flag}: {error}"
        );
    }
    let restricted = parse_error(&["--restrict", "--seccomp", "curated", "--serve", "/s.sock"]);
    assert!(
        restricted.contains("--serve cannot be used with --restrict"),
        "{restricted}"
    );
    let alone = parse_error(&[
        "--host-rootfs",
        "--serve-until-closed",
        "/dev/fd/3",
        "/bin/true",
    ]);
    assert!(
        alone.contains("--serve-until-closed requires --serve"),
        "{alone}"
    );
}

#[test]
fn a_session_parses_with_a_provisioner_and_without_a_profile() {
    // A provisioning run with no command provisions and exits; one that
    // serves goes on to serve in what it provisioned.
    let options = run_options(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-tar",
        "/tarballs/alpine.tar.gz",
        "--serve",
        "/s.sock",
    ]);
    assert!(options.serve.is_some() && options.provision_tar.is_some());
}

/// The call an `--exec` command line parses to, with its event stream.
fn exec_call(args: &[&str]) -> (client::Call, Option<PathBuf>) {
    match parse_args(args).expect("the client's command line parses") {
        Invocation::Exec { call, events } => (*call, events),
        _ => panic!("{args:?} is not a client's command line"),
    }
}

/// The `exec` request's parameters a call sends, as the session reads them.
fn exec_params(call: &client::Call) -> serde_json::Value {
    serde_json::to_value(&call.params).expect("the parameters write")
}

#[test]
fn a_client_takes_a_further_commands_settings_and_its_command() {
    let (call, events) = exec_call(&[
        "--exec",
        "/run/user/1000/s.sock",
        "--chdir",
        "/work",
        "--setenv",
        "A",
        "b",
        "--setenv",
        "C",
        "d",
        "--no-path-lookup",
        "--stdin=null",
        "--timeout",
        "1.5",
        "--kill-after",
        "2",
        "--events",
        "/dev/fd/3",
        "--",
        "cargo",
        "test",
        "--help",
    ]);
    assert_eq!(call.socket, Path::new("/run/user/1000/s.sock"));
    assert_eq!(events.as_deref(), Some(Path::new("/dev/fd/3")));
    assert_eq!(
        exec_params(&call),
        serde_json::json!({
            "command": "cargo",
            "args": ["test", "--help"],
            "env": [["A", "b"], ["C", "d"]],
            "cwd": "/work",
            "path-lookup": false,
            "stdin": "null",
            "stdout": "passed",
            "stderr": "passed",
            "timeout": 1.5,
            "kill-after": 2.0,
        })
    );

    // Without `--` the first argument that is no flag begins the command,
    // and what follows it is the command's, a flag of fcage's included.
    // The grace alone is the session's for a client that goes.
    let (call, events) = exec_call(&[
        "--kill-after",
        "1",
        "--exec=/s.sock",
        "/bin/sh",
        "--help",
        "--rootfs",
    ]);
    assert_eq!(events, None);
    assert_eq!(
        exec_params(&call),
        serde_json::json!({
            "command": "/bin/sh",
            "args": ["--help", "--rootfs"],
            "stdin": "passed",
            "stdout": "passed",
            "stderr": "passed",
            "kill-after": 1.0,
        })
    );
    assert!(matches!(
        parse_args(&["--exec", "/s.sock", "--help", "/bin/sh"]),
        Ok(Invocation::Help)
    ));
}

#[test]
fn a_client_refuses_what_configures_a_sandbox_and_a_missing_command() {
    for (args, expected) in [
        (&["--exec", "/s.sock"][..], "--exec requires a command"),
        (&["--exec", "", "/bin/true"], "an empty value"),
        (
            &["--exec", "/s.sock", "--rootfs", "/r", "/bin/true"],
            "--rootfs cannot be used with --exec",
        ),
        (
            &["--host-rootfs", "--exec", "/s.sock", "/bin/true"],
            "--host-rootfs cannot be used with --exec",
        ),
        (
            &["--exec", "/s.sock", "--serve", "/t.sock", "/bin/true"],
            "--serve cannot be used with --exec",
        ),
        (
            &["--exec", "/s.sock", "--setenv", "A=B", "c", "/bin/true"],
            "not a valid environment variable name",
        ),
        (
            &["--exec", "/s.sock", "--stdin", "closed", "/bin/true"],
            "--stdin accepts",
        ),
        (
            &["--exec", "/s.sock", "--chdri", "/w", "/bin/true"],
            "Try 'fcage --chdir'",
        ),
    ] {
        let error = parse_error(args);
        assert!(error.contains(expected), "{args:?}: {error}");
    }
}

#[test]
fn kill_after_requires_timeout() {
    let err = parse_run(&["--rootfs", "/r", "--kill-after", "5", "/bin/true"])
        .err()
        .expect("--kill-after alone has nothing to hang on");
    assert!(err.contains("--kill-after requires --timeout"), "{err}");
    // With a timeout it is accepted.
    parse_run(&[
        "--rootfs",
        "/r",
        "--timeout",
        "10",
        "--kill-after",
        "5",
        "/bin/true",
    ])
    .expect("--kill-after with --timeout is valid");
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
