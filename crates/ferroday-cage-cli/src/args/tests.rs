use std::path::{Path, PathBuf};

use ferroday_cage::provision::{Protected, ProvisionError};
use ferroday_cage::{Cage, CageBuilder, IdRange, Overlay, ResolvedCgroup, SeccompRules};

use super::fixture::{parse_args, parse_error, rules_of, run_options, sysno};
use super::flags::Section;
use super::values::{parse_identity_map, parse_seconds};
use super::*;
use crate::client;
use crate::launch::fixture::flags_stack;
use crate::modes::Removal;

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
    // A mode refuses everything but its own options, so without this a
    // misspelling of one of them reads as a launch flag given to the wrong
    // invocation.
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
        options.process.command_line,
        ["/bin/mytool", "--export-rootfs", "/tmp/out"],
    );
}

#[test]
fn a_commands_own_flags_do_not_choose_the_mode_without_a_separator() {
    // `--` is optional, and the synopsis says so: the command is the first
    // argument that is neither an option nor the value of one, and
    // everything after it is the command's. A pre-scan that stopped only at
    // `--` read a mode flag out of the command's own arguments, read the
    // command line as that mode, and reported the launch flag it then met
    // as the problem -- blaming --rootfs for an export nobody asked for.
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
        options.process.command_line,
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
        matches!(invocation, Invocation::Export(_)),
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
    assert_eq!(options.process.command_line, ["/bin/sh"]);
    assert_eq!(options.process.setenv.len(), 1);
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
    // A provisioner's modifier is part of it, whichever provisioner it is,
    // and so is where the run reports, which it does as a launch does.
    let provisioned = run_options(&[
        "--rootfs",
        "/roots/r",
        "--provision-tar",
        "/a.tar",
        "--tar-list-disagreement",
        "list-wins",
        "--events",
        "/dev/fd/3",
    ]);
    assert!(provisioned.process.command_line.is_empty());
    assert_eq!(
        provisioned.tar_list_disagreement,
        Some(ferroday_cage::provision::ListDisagreement::ListWins),
    );
    assert_eq!(provisioned.events.as_deref(), Some(Path::new("/dev/fd/3")));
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
    assert_eq!(options.alpine.architecture.as_deref(), Some("aarch64"));
    // Repeatable and comma-separated, as the Debian list flags are.
    assert_eq!(options.alpine.include, ["build-base", "git", "curl"]);
    assert_eq!(options.alpine.exclude, ["docs"]);
    assert_eq!(options.alpine.components, ["main", "community"]);
    assert!(options.alpine.extract_only);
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
        Invocation::GentooPackages(GentooPackagesRequest {
            architecture,
            binhost,
            ..
        }) => {
            assert_eq!(architecture, "amd64");
            assert_eq!(binhost, "x86-64");
        }
        _ => panic!("expected a binhost listing"),
    }
    match parse_args(&["--gentoo-installed=/roots/gentoo"]).expect("the listing parses") {
        Invocation::GentooInstalled(GentooInstalledRequest { root }) => {
            assert_eq!(root, Path::new("/roots/gentoo"))
        }
        _ => panic!("expected an installed listing"),
    }
    // A flag belonging to a launch is a conflict rather than something the
    // listing quietly ignores.
    let error = parse_error(&["--gentoo-packages", "amd64", "--rootfs", "/roots/x"]);
    assert!(error.contains("--gentoo-packages"), "{error}");
    let error = parse_error(&["--gentoo-installed", "/roots/x", "--gentoo-mirror", "u"]);
    assert!(error.contains("--gentoo-installed"), "{error}");
    // And each requires its value.
    assert!(parse_error(&["--gentoo-installed"]).contains("requires a directory"));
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
        Invocation::GentooVariants(GentooVariantsRequest {
            architecture,
            mirror,
            fallbacks,
            max_pointer_age,
        }) => {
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
        Invocation::GentooVariants(GentooVariantsRequest {
            mirror, fallbacks, ..
        }) => (mirror, fallbacks),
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
fn the_debian_keyring_horizon_takes_the_keyring_alone() {
    let keyring = |args: &[&str]| match parse_args(args).expect("the horizon parses") {
        Invocation::DebianKeyring(request) => request.keyring().map(Path::to_path_buf),
        _ => panic!("{args:?} is the Debian keyring's horizon"),
    };
    assert_eq!(keyring(&["--debian-keyring-horizon"]), None);
    assert_eq!(
        keyring(&["--debian-keyring-horizon", "--debian-keyring", "/k.gpg"]),
        Some(PathBuf::from("/k.gpg"))
    );
    assert_eq!(
        keyring(&["--debian-keyring", "/k.gpg", "--debian-keyring-horizon"]),
        Some(PathBuf::from("/k.gpg")),
        "the mode is found past the flags before it"
    );
    // What shapes a bootstrap rather than names its anchor is refused.
    let error = parse_error(&["--debian-keyring-horizon", "--debian-mirror", "http://x"]);
    assert!(error.contains("--debian-mirror"), "{error}");
    let error = parse_error(&["--debian-keyring-horizon", "--gentoo-keyring-horizon"]);
    assert!(error.contains("--gentoo-keyring-horizon"), "{error}");
}

#[test]
fn the_host_report_takes_only_json_and_print_resolved_rides_a_launch() {
    assert!(matches!(
        parse_args(&["--host-report"]).expect("the report parses"),
        Invocation::HostReport(HostReportRequest { json: false }),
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
fn the_apparmor_profile_takes_no_other_flag() {
    assert!(matches!(
        parse_args(&["--apparmor-profile"]).expect("the mode parses"),
        Invocation::AppArmorProfile,
    ));
    // The profile is one text, so neither a launch's flag nor a listing's
    // form has anything to say of it.
    for other in [&["--rootfs", "/roots/a"][..], &["--json"]] {
        let args = [&["--apparmor-profile"][..], other].concat();
        let error = parse_error(&args);
        assert!(error.contains(other[0]), "{error}");
    }
}

#[test]
fn print_profile_takes_the_profiles_and_no_flag_of_a_launch() {
    let Invocation::PrintProfile(request) = parse_args(&[
        "--profile",
        "/a",
        "--print-profile",
        "--json",
        "--profile=/b",
    ])
    .expect("the mode parses") else {
        panic!("another mode");
    };
    assert_eq!(request.profiles, [Path::new("/a"), Path::new("/b")]);
    assert!(request.json);
    // A flag is no part of a profile, so what is printed would leave it out.
    let error = parse_error(&["--print-profile", "--profile", "/a", "--share-net"]);
    assert!(error.contains("--share-net"), "{error}");
    let error = parse_error(&["--print-profile"]);
    assert!(error.contains("requires --profile"), "{error}");
    // A restricted profile composes with nothing.
    parse_error(&["--print-profile", "--restricted-profile", "/a"]);
}

#[test]
fn json_is_taken_by_every_listing_and_refused_by_a_launch_that_lists_nothing() {
    // Before or after the flag that selects the mode, since the pre-scan
    // walks past a bare flag as it walks past any other.
    for args in [["--host-report", "--json"], ["--json", "--host-report"]] {
        assert!(matches!(
            parse_args(&args).expect("the report parses"),
            Invocation::HostReport(HostReportRequest { json: true }),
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
        Invocation::Changes(ChangesRequest { json: true, .. }),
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
        Invocation::ApplyChanges(ApplyChangesRequest { json: true, .. }),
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
fn a_flag_that_selects_a_mode_belongs_to_that_mode_alone() {
    // The pre-scan routes an invocation on the mode its first selecting flag
    // names, and a flag that named two would route it nowhere.
    for flag in FLAGS.iter().filter(|flag| flag.selects) {
        assert!(
            flag.selected().is_some(),
            "{} selects a mode and is taken by {:?}",
            flag.long,
            flag.modes,
        );
    }
}

#[test]
fn every_flag_the_help_names_is_one_the_parser_accepts() {
    // A flag is offered to each mode's vocabulary in turn, since some
    // belong to one mode only -- `--clamp-mtime` is an export's -- and
    // trying all of them is what covers the whole table.
    for flag in FLAGS {
        if flag.modes.is_empty() {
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
        assert!(recognized, "the table holds {long}, which no mode accepts");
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
fn remove_rootfs_takes_the_identity_map_the_tree_was_written_under() {
    // A tree provisioned under the single-identity map is removed under it
    // too, whichever side of the destination the flag appears on.
    for args in [
        ["--identity-map", "single", "--remove-rootfs", "/roots/a"].as_slice(),
        ["--remove-rootfs", "/roots/a", "--identity-map=single"].as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove(RemoveRequest { map, .. }) => assert_eq!(map, IdentityMap::Single),
            _ => panic!("expected a removal for {args:?}"),
        }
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
    let options = run_options(&[
        "--rootfs",
        "/r",
        "--provision-gentoo",
        "amd64",
        "--gentoo-variant",
        "openrc",
        "--gentoo-prefer-use",
        "-systemd",
        "/bin/true",
    ]);
    assert_eq!(options.gentoo_prefer_use, ["-systemd"]);
}

#[test]
fn a_value_that_is_a_flags_spelling_is_written_joined() {
    // The escape hatch the refusal names, so a path that really is spelled
    // like a flag stays reachable.
    match parse_args(&["--remove-rootfs=--identity-map"]).expect("the removal should parse") {
        Invocation::Remove(RemoveRequest { dest, .. }) => {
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

/// The export an argument list parses to, panicking if it is anything else.
fn parse_export_args(args: &[&str]) -> (PathBuf, Option<PathBuf>, IdentityMap, Option<i64>) {
    match parse_args(args).expect("the export should parse") {
        Invocation::Export(ExportRequest {
            source,
            dest,
            map,
            clamp_mtime,
        }) => (source, dest, map, clamp_mtime),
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
    assert_eq!(options.debian.source_date_epoch, Some(1_700_000_000));
    let options = run_options(&[
        "--rootfs",
        "/roots/trixie",
        "--provision-debian",
        "trixie",
        "--debian-source-date-epoch=1700000000",
    ]);
    assert_eq!(options.debian.source_date_epoch, Some(1_700_000_000));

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
fn an_alpine_source_date_epoch_is_a_timestamp_named_by_its_own_flag() {
    let options = run_options(&[
        "--rootfs",
        "/roots/alpine",
        "--provision-alpine",
        "v3.23",
        "--alpine-source-date-epoch",
        "1700000000",
    ]);
    assert_eq!(options.alpine.source_date_epoch, Some(1_700_000_000));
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

    // A hide by pattern names one pattern, and takes its place too.
    let options = run_options(&[
        "--host-rootfs",
        "--hide-matching",
        "/srv/work",
        ".env*",
        "--hide",
        "/srv/work/key",
        "/bin/true",
    ]);
    let [Mount::HideMatching(matching), Mount::Hide(_)] = &options.mounts[..] else {
        panic!("a hide by pattern, then a hide: {:?}", options.mounts);
    };
    assert_eq!(matching.get_target(), Path::new("/srv/work"));
    assert_eq!(matching.get_names(), [".env*"]);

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
fn the_mount_filter_is_turned_off_and_on_again_by_name() {
    let of = |flags: &[&str]| {
        let mut args = vec!["--empty-rootfs"];
        args.extend(flags);
        args.push("/bin/true");
        run_options(&args).mount_filter
    };
    assert_eq!(of(&[]), None);
    assert_eq!(of(&["--no-mount-filter"]), Some(false));
    assert_eq!(
        of(&["--no-mount-filter", "--mount-filter"]),
        Some(true),
        "the last flag wins"
    );
}

#[test]
fn vsock_is_allowed_and_refused_again_by_name() {
    let of = |flags: &[&str]| {
        let mut args = vec!["--empty-rootfs"];
        args.extend(flags);
        args.push("/bin/true");
        run_options(&args).process.allow_vsock
    };
    assert_eq!(of(&[]), None);
    assert_eq!(of(&["--allow-vsock"]), Some(true));
    assert_eq!(
        of(&["--allow-vsock", "--no-allow-vsock"]),
        Some(false),
        "the last flag wins"
    );
}

#[test]
fn cgroup_limits_without_a_parent_are_refused_unless_they_are_not_required() {
    let options = run_options(&["--empty-rootfs", "--cgroup", "pids-max=8", "/bin/true"]);
    assert_eq!(options.process.cgroup_required, None);
    let options = run_options(&[
        "--empty-rootfs",
        "--cgroup",
        "pids-max=8",
        "--no-cgroup-required",
        "/bin/true",
    ]);
    assert_eq!(options.process.cgroup_required, Some(false));
    let options = run_options(&[
        "--empty-rootfs",
        "--no-cgroup-required",
        "--cgroup-required",
        "/bin/true",
    ]);
    assert_eq!(
        options.process.cgroup_required,
        Some(true),
        "the last flag wins"
    );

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
fn a_landlock_grant_takes_the_access_letters_a_profile_does() {
    let granted = |access: &str| {
        let options = run_options(&["--empty-rootfs", "--landlock-fs", access, "/x", "/bin/true"]);
        let [(path, access)] = &options.process.landlock[..] else {
            panic!("one grant: {:?}", options.process.landlock);
        };
        assert_eq!(path, Path::new("/x"));
        *access
    };
    let in_a_profile = |access: &str| {
        let profile = format!("[[hardening.landlock-fs]]\naccess = \"{access}\"\npath = \"/x\"\n");
        let builder: CageBuilder = toml::from_str(&profile).expect("the profile parses");
        let (access, _) = builder.get_landlock_fs().next().expect("one grant");
        access
    };
    for (letters, access) in [
        ("r", FsAccess::READ),
        ("w", FsAccess::WRITE),
        ("x", FsAccess::EXECUTE),
        ("u", FsAccess::RESOLVE_UNIX),
        ("rw", FsAccess::READ | FsAccess::WRITE),
        ("XR", FsAccess::READ | FsAccess::EXECUTE),
        ("rwxu", FsAccess::all()),
    ] {
        assert_eq!(granted(letters), access, "{letters}");
        assert_eq!(in_a_profile(letters), access, "{letters}");
    }
    // The shorthands are sets of it, and all of them are one list.
    let options = run_options(&[
        "--empty-rootfs",
        "--landlock-ro",
        "/a",
        "--landlock-fs",
        "rw",
        "/b",
        "--landlock-rw",
        "/c",
        "/bin/true",
    ]);
    let listed: Vec<_> = options
        .process
        .landlock
        .iter()
        .map(|(path, access)| (path.to_str().unwrap(), access.to_string()))
        .collect();
    let expected = [("/a", "rx"), ("/b", "rw"), ("/c", "rwx")];
    assert_eq!(
        listed,
        expected.map(|(path, access)| (path, access.to_string()))
    );

    for refused in ["rz", "rr", "read"] {
        let error = parse_error(&["--landlock-fs", refused, "/x", "/bin/true"]);
        assert!(
            error.contains("--landlock-fs") && error.contains(refused),
            "{error}"
        );
    }
    let error = parse_error(&["--landlock-fs", "r"]);
    assert!(error.contains("an access set and a path"), "{error}");

    // A restriction takes it, and a grant of `u` alone confines nothing.
    run_options(&["--restrict", "--landlock-fs", "r", "/x", "/bin/true"]);
    let error = parse_error(&["--restrict", "--landlock-fs", "u", "/x", "/bin/true"]);
    assert!(error.contains("requires at least one grant"), "{error}");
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
    assert_eq!(options.process.landlock_resolve_unix, Some(false));
    assert_eq!(
        options.process.landlock,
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
fn an_empty_overlay_lower_is_refused_by_every_mode_that_takes_one() {
    // The empty value an unset variable expands to names no lower, in a
    // launch as in the modes that read a run's changes against its lowers,
    // and it is the usage error it is wherever the flag is met.
    let none: &[&str] = &[];
    for (line, command) in [
        (
            ["--overlay-upper", "/tmp/up"].as_slice(),
            ["/bin/true"].as_slice(),
        ),
        (&["--changes", "/tmp/up"], none),
        (&["--apply-changes", "/tmp/up", "--to", "/tmp/to"], none),
    ] {
        for lower in [["--overlay-lower", ""].as_slice(), &["--overlay-lower="]] {
            let args = [line, lower, command].concat();
            assert_eq!(
                parse_error(&args),
                "--overlay-lower requires a directory, and was given an empty value, which is \
                 what an unset variable expands to",
                "{args:?}",
            );
        }
    }
}

#[test]
fn a_change_listing_and_an_application_take_their_flags_as_given() {
    // What each mode is built from, field by field: the lowers in the order
    // given under the last upper named, the protections in the order given
    // after the library's defaults unless --no-protection drops those, and
    // --since read as seconds since the epoch.
    let Invocation::Changes(ChangesRequest { overlay, json }) = parse_args(&[
        "--overlay-lower",
        "/roots/base",
        "--changes",
        "/roots/first",
        "--overlay-lower=/roots/tools",
        "--changes=/roots/up",
    ])
    .expect("the listing parses") else {
        panic!("expected a change listing");
    };
    let base = Overlay::new().lower("/roots/base");
    assert_eq!(
        overlay,
        base.clone().lower("/roots/tools").upper("/roots/up")
    );
    assert!(!json);

    let apply = |given: &[&str]| {
        let mut args = vec![
            "--apply-changes",
            "/roots/up",
            "--overlay-lower",
            "/roots/base",
            "--to",
            "/roots/target",
        ];
        args.extend_from_slice(given);
        match parse_args(&args).expect("the application parses") {
            Invocation::ApplyChanges(ApplyChangesRequest {
                overlay,
                to,
                protected,
                only,
                since,
                links_leading_out,
                json,
            }) => (overlay, to, protected, only, since, links_leading_out, json),
            _ => panic!("expected an application of {args:?}"),
        }
    };
    let (overlay, to, protected, only, since, links_leading_out, json) = apply(&[]);
    assert_eq!(overlay, base.upper("/roots/up"));
    assert_eq!(to, PathBuf::from("/roots/target"));
    assert_eq!(protected, Protected::defaults());
    assert!(only.is_empty());
    assert_eq!(since, None);
    assert!(!links_leading_out && !json);

    let (_, to, protected, only, since, links_leading_out, json) = apply(&[
        "--protect",
        "etc/shadow",
        "--protect-name=keys",
        "--protect",
        "var/lib/db",
        "--only",
        "etc",
        "--only=usr/local",
        "--since",
        "1700000000",
        "--links-leading-out",
        "--json",
        "--to",
        "/roots/second",
    ]);
    let mut expected = Protected::defaults();
    expected.extend([
        Protected::path("etc/shadow"),
        Protected::name("keys"),
        Protected::path("var/lib/db"),
    ]);
    assert_eq!(protected, expected);
    assert_eq!(
        to,
        PathBuf::from("/roots/second"),
        "the last --to is the one"
    );
    assert_eq!(only, [PathBuf::from("etc"), PathBuf::from("usr/local")]);
    assert_eq!(
        since,
        Some(std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
    );
    assert!(links_leading_out && json);

    let (_, _, protected, ..) = apply(&["--protect", "etc/shadow", "--no-protection"]);
    assert_eq!(
        protected,
        [Protected::path("etc/shadow")],
        "--no-protection drops the defaults and keeps the caller's own",
    );

    // A run began at a time the clock holds, after 1970.
    let refused = |since: &str| {
        parse_error(&[
            "--apply-changes",
            "/roots/up",
            "--overlay-lower",
            "/roots/base",
            "--to",
            "/roots/target",
            "--since",
            since,
        ])
    };
    assert_eq!(
        refused("-1"),
        "--since: -1 is no time a run began at: it is before 1970 or past what the clock holds",
    );
    assert_eq!(
        refused("today"),
        "--since: \"today\" is not a Unix timestamp in whole seconds",
    );
}

#[test]
fn the_grace_a_launch_defaults_to_is_the_one_its_help_states() {
    // The help is text, so the number in it is stated twice; this holds the
    // two together.
    let flag = FLAGS
        .iter()
        .find(|flag| flag.long == "--kill-after")
        .expect("--kill-after is in the table");
    let stated = format!("(default {})", KILL_AFTER.as_secs());
    assert!(
        flag.help.concat().contains(&stated),
        "{:?} does not say {stated}",
        flag.help,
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
fn a_syscall_list_naming_none_is_refused() {
    // A list of nothing but separators asks for a policy and names nothing in
    // it, so it is refused, as an empty one is, rather than read as no flag at
    // all, which would launch without the filter or under a profile's instead.
    for flag in ["--seccomp-allow", "--seccomp-deny"] {
        for value in [",", " , "] {
            let error = parse_error(&["--empty-rootfs", flag, value, "/bin/true"]);
            assert!(
                error.contains("requires at least one syscall name"),
                "{flag} {value:?}: {error}",
            );
        }
    }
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
    let options = run_options(&[
        "--rootfs",
        "/r",
        "--seccomp",
        "curated",
        "--seccomp-relax",
        "ptrace,unshare",
        "/bin/true",
    ]);
    assert_eq!(options.seccomp_relax, [sysno("ptrace"), sysno("unshare")]);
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
        options.process.landlock_scope,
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
    assert_eq!(options.process.landlock_scope, Some(Vec::new()));
    assert!(parse_error(&["--landlock-scope", "signals", "/bin/true"]).contains("signals"));
}

/// A mode's invocation is built from what the flag that selects it was given,
/// which every command line that gets that far holds, wherever another flag
/// stands beside it and whatever the value looks like.
#[test]
fn a_mode_is_built_only_once_the_flag_that_selects_it_was_applied() {
    let given = |flag: &Flag| match flag.arity() {
        Arity::Bare => vec![flag.long],
        Arity::One => vec![flag.long, "/srv/x"],
        Arity::Two => vec![flag.long, "/srv/x", "/srv/y"],
    };
    let mut built = 0;
    for selecting in FLAGS.iter().filter(|flag| flag.selected().is_some()) {
        let joined = format!("{}=/srv/x", selecting.long);
        for selected in [given(selecting), vec![selecting.long], vec![&joined]] {
            for beside in FLAGS {
                let alone = vec![beside.long];
                for beside in [given(beside), alone, vec!["--"], vec!["-"], vec!["x"]] {
                    // Building it panics where the flag was not applied.
                    built += usize::from(parse_args(&[&selected[..], &beside].concat()).is_ok());
                    built += usize::from(parse_args(&[&beside[..], &selected].concat()).is_ok());
                }
            }
        }
    }
    assert!(built > 100, "{built} modes were built");
}

/// Whatever a flag's value is refused for, the refusal says which flag was
/// given it, so a command line with several is one to correct.
#[test]
fn a_refused_value_names_the_flag_it_was_given_to() {
    let junk = ["bogus", "bogus=1", "ptrace, bogus", "-1", ",", "suite=s=1"];
    let mut refused = 0;
    for flag in FLAGS {
        for value in junk {
            let (mut options, value) = (Options::default(), OsString::from(value));
            let taken = match flag.take {
                Take::One(set) => set(&mut options, flag.long, value.clone()),
                Take::Two(set) => set(&mut options, flag.long, value.clone(), value.clone()),
                Take::Bare(_) | Take::Refused(_) => continue,
            };
            if let Err(error) = taken {
                assert!(error.contains(flag.long), "{value:?}: {error}");
                refused += 1;
            }
        }
    }
    assert!(refused > 100, "{refused} refusals were held to it");
}

#[test]
fn profile_flags_set_the_trust_mode() {
    // --profile loads fully trusted.
    let options = run_options(&["--profile", "/p.toml", "/bin/true"]);
    assert_eq!(options.profiles, [Path::new("/p.toml")]);
    assert!(!options.profile_restricted);

    // --restricted-profile loads under the restricted policy.
    let options = run_options(&["--restricted-profile", "/p.toml", "/bin/true"]);
    assert_eq!(options.profiles, [Path::new("/p.toml")]);
    assert!(options.profile_restricted);

    // The two are mutually exclusive.
    parse_error(&["--profile", "/a", "--restricted-profile", "/b", "/bin/true"]);

    // Trusted profiles compose, in the order given, whichever way each is
    // spelled and whatever stands between them.
    let options = run_options(&[
        "--profile",
        "/a",
        "--share-net",
        "--profile=/b",
        "/bin/true",
    ]);
    assert_eq!(options.profiles, [Path::new("/a"), Path::new("/b")]);

    // A second restricted one is refused: it would take off what the first put
    // on.
    let error = parse_error(&["--restricted-profile", "/a", "--restricted-profile=/b"]);
    assert!(
        error.starts_with("--restricted-profile is given twice, as \"/a\" and \"/b\""),
        "{error}"
    );
}

#[test]
fn a_forward_listens_on_a_loopback_port_of_the_isolated_network() {
    let options = run_options(&[
        "--rootfs",
        "/r",
        "--forward-loopback",
        "4100",
        "/run/egress.sock",
        "--forward-loopback",
        "[::1]:80",
        "127.0.0.1:8080",
        "/bin/true",
    ]);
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
fn netstack_conflicts_with_share_net() {
    // Sharing the host network contradicts the native stack.
    let err = parse_error(&["--rootfs", "/r", "--netstack", "--share-net", "/bin/true"]);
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
    // A name is no address.
    let err = parse_error(&["--rootfs", "/r", "--nameserver", "ns.example", "/bin/true"]);
    assert!(
        err.contains("IP address") && err.contains("ns.example"),
        "{err}"
    );
}

#[test]
fn resolver_wait_takes_seconds() {
    let options = run_options(&["--rootfs", "/r", "--resolver-wait", "90", "/bin/true"]);
    assert_eq!(options.resolver_wait, Some(Duration::from_secs(90)));
    let err = parse_error(&["--rootfs", "/r", "--resolver-wait", "0", "/bin/true"]);
    assert!(err.contains("--resolver-wait"), "{err}");
}

#[test]
fn the_log_flag_reaches_the_launch_and_needs_the_stack() {
    let options = run_options(&["--rootfs", "/r", "--netstack", "--netstack-log", "/x"]);
    assert!(options.netstack_log);
    let err = parse_error(&["--rootfs", "/r", "--netstack-log", "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn reporting_servers_needs_the_log_that_writes_them() {
    let report = "--netstack-report-servers";
    let log = "--netstack-log";
    let options = run_options(&["--rootfs", "/r", "--netstack", log, report, "/x"]);
    assert_eq!(options.netstack_report_servers, Some(true));
    let err = parse_error(&["--rootfs", "/r", "--netstack", report, "/x"]);
    assert!(err.contains("requires --netstack-log"), "{err}");
    let err = parse_error(&["--rootfs", "/r", report, "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
    // Turned off, there is nothing to write.
    let off = "--netstack-no-report-servers";
    let options = run_options(&["--rootfs", "/r", "--netstack", report, off, "/x"]);
    assert_eq!(options.netstack_report_servers, Some(false));
}

#[test]
fn a_run_that_learns_is_refused_what_contradicts_it() {
    let learn = |flags: &[&'static str]| {
        let line = ["--rootfs", "/r", "--netstack", "--netstack-learn", "l.toml"];
        [&line[..], flags, &["/x"]].concat()
    };
    let options = run_options(&learn(&["--netstack-deny", "@local", "--netstack-log"]));
    assert_eq!(options.netstack_learn.as_deref(), Some(Path::new("l.toml")));
    for flags in [
        &["--netstack-allow", "example.com"][..],
        &["--netstack-no-report-servers"],
        &["--netstack-ask", "ask.sock"],
        &["--print-resolved"],
    ] {
        let err = parse_error(&learn(flags));
        let named = format!("--netstack-learn cannot be used with {}", flags[0]);
        assert!(err.contains(&named), "{err}");
    }
    let err = parse_error(&["--rootfs", "/r", "--netstack-learn", "l.toml", "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn a_run_that_asks_is_refused_what_contradicts_it() {
    let ask = |flags: &[&'static str], command: &[&'static str]| {
        let line = ["--rootfs", "/r", "--netstack", "--netstack-ask", "a.sock"];
        [&line[..], flags, command].concat()
    };
    let options = run_options(&ask(&["--netstack-ask-timeout", "2.5"], &["/x"]));
    assert_eq!(options.netstack_ask.as_deref(), Some(Path::new("a.sock")));
    let window = Duration::from_millis(2500);
    assert_eq!(options.netstack_ask_timeout, Some(window));
    run_options(&ask(&["--serve", "s.sock"], &[]));

    let err = parse_error(&ask(&["--serve", "a.sock"], &[]));
    assert!(err.contains("the same socket as --serve"), "{err}");
    let err = parse_error(&ask(&["--print-resolved"], &["/x"]));
    assert!(
        err.contains("cannot be used with --print-resolved"),
        "{err}"
    );
    let err = parse_error(&ask(&["--netstack-ask-timeout", "0"], &["/x"]));
    assert!(err.contains("a positive number of seconds"), "{err}");
    let timeout = ["--netstack", "--netstack-ask-timeout", "5", "/x"];
    let err = parse_error(&[&["--rootfs", "/r"], &timeout[..]].concat());
    assert!(err.contains("requires --netstack-ask"), "{err}");
    let err = parse_error(&["--rootfs", "/r", "--netstack-ask", "a.sock", "/x"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn netstack_modifiers_require_netstack() {
    let err = parse_error(&["--rootfs", "/r", "--netstack-mtu", "1400", "/bin/true"]);
    assert!(err.contains("require --netstack"), "{err}");
}

#[test]
fn terminal_conflicts_with_a_null_stdin() {
    // A terminal is all three of the command's standard streams, so a
    // stated disposition for one means two different things were asked for.
    // Named here rather than left to the launch, so the message names both
    // flags.
    let err = parse_error(&[
        "--rootfs",
        "/r",
        "--terminal",
        "--stdin",
        "null",
        "/bin/true",
    ]);
    assert!(err.contains("--terminal"), "{err}");
    assert!(err.contains("--stdin"), "{err}");
}

#[test]
fn terminal_conflicts_with_a_null_stdin_under_restrict() {
    // The restriction fallback supports a terminal too, so the same
    // contradiction has to be caught on that path — which returns before
    // the launch checks below it.
    let err = parse_error(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--terminal",
        "--stdin=null",
        "/bin/true",
    ]);
    assert!(err.contains("--terminal"), "{err}");
}

#[test]
fn terminal_composes_with_a_restriction_and_with_the_native_stack() {
    // Both are advertised independently, so both compose: a restriction
    // allocates its own pseudoterminal, and a native-stack run takes the
    // pending path and hands the primary over before the command runs.
    run_options(&[
        "--restrict",
        "--seccomp",
        "curated",
        "--terminal",
        "/bin/true",
    ]);
    run_options(&["--rootfs", "/r", "--netstack", "--terminal", "/bin/true"]);
}

#[test]
fn netstack_conflicts_with_restrict() {
    // The native stack has no meaning under a restriction.
    let err = parse_error(&[
        "--restrict",
        "--netstack",
        "--landlock-ro",
        "/lib",
        "/bin/true",
    ]);
    assert!(err.contains("--netstack"), "{err}");
}

#[test]
fn restrict_requires_a_grant() {
    // Without a Landlock or seccomp grant a restriction confines nothing;
    // it is a usage error, not a launch error.
    let err = parse_error(&["--restrict", "/bin/true"]);
    assert!(err.contains("at least one grant"), "{err}");
    // A scope is not a grant: it enrolls no path and no port, so the
    // filesystem and the network stay open, and the help says so.
    let err = parse_error(&["--restrict", "--landlock-scope", "signal", "/bin/true"]);
    assert!(err.contains("--landlock-scope alone"), "{err}");
    let help = usage();
    assert!(
        help.contains("--restrict") && help.contains("requires a Landlock"),
        "the help names what a restriction requires",
    );
    // A single grant satisfies it, and so does an errno answer alone.
    run_options(&["--restrict", "--landlock-ro", "/lib", "/bin/true"]);
    run_options(&["--restrict", "--seccomp-errno", "ptrace=EPERM", "/bin/true"]);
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
        Some(Duration::from_secs(3)),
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
        Invocation::Exec(ExecRequest { call, events, .. }) => (*call, events),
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
fn a_client_on_a_terminal_passes_no_stream() {
    let (call, _) = exec_call(&["--exec", "/s.sock", "--terminal", "--", "/bin/sh"]);
    assert!(call.terminal);
    // The terminal's size is the client's own terminal's, read when it runs,
    // so the parsed request states none.
    assert_eq!(
        exec_params(&call),
        serde_json::json!({
            "command": "/bin/sh",
            "stdin": "null",
            "stdout": "null",
            "stderr": "null",
        })
    );
    let (call, _) = exec_call(&["--exec", "/s.sock", "/bin/sh"]);
    assert!(!call.terminal);
}

#[test]
fn a_client_refuses_what_configures_a_sandbox_and_a_missing_command() {
    for (args, expected) in [
        (&["--exec", "/s.sock"][..], "--exec requires a command"),
        (
            &[
                "--exec",
                "/s.sock",
                "--terminal",
                "--stdin",
                "null",
                "/bin/sh",
            ],
            "--terminal cannot be used with --stdin null",
        ),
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
fn an_approver_takes_a_socket_and_nothing_else() {
    for args in [&["--approve", "/a.sock"][..], &["--approve=/a.sock"]] {
        match parse_args(args) {
            Ok(Invocation::Approve(request)) => {
                assert_eq!(request.socket, PathBuf::from("/a.sock"), "{args:?}");
            }
            _ => panic!("{args:?} is no approver"),
        }
    }
    for (args, expected) in [
        (&["--approve"][..], "--approve requires a socket"),
        (&["--approve", ""], "an empty value"),
        (
            &["--approve", "/a.sock", "--netstack"],
            "--netstack cannot be used with --approve",
        ),
        (
            &["--approve", "/a.sock", "--events", "/e"],
            "--events cannot be used with --approve",
        ),
        (&["--approve", "/a.sock", "/bin/true"], "/bin/true"),
    ] {
        let error = parse_error(args);
        assert!(error.contains(expected), "{args:?}: {error}");
    }
}

#[test]
fn kill_after_requires_timeout() {
    // --kill-after alone has nothing to hang on.
    let err = parse_error(&["--rootfs", "/r", "--kill-after", "5", "/bin/true"]);
    assert!(err.contains("--kill-after requires --timeout"), "{err}");
    // With a timeout it is accepted.
    run_options(&[
        "--rootfs",
        "/r",
        "--timeout",
        "10",
        "--kill-after",
        "5",
        "/bin/true",
    ]);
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
                ("debian", "plan") => options.debian.plan,
                ("debian", _) => options.debian.pin,
                (_, "plan") => options.alpine.plan,
                _ => options.alpine.pin,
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
fn a_plan_is_printed_for_a_run_that_resolves_packages_and_launches_nothing() {
    // A Debian or an Alpine resolution reads no tree, so it needs no root, and
    // one named is no error: the flag joins a provisioning command line whole.
    for provision in [
        ["--provision-debian", "trixie"],
        ["--provision-alpine", "v3.23"],
    ] {
        let printed = [&provision[..], &["--print-plan"]].concat();
        assert!(run_options(&printed).print_plan, "{provision:?}");
        run_options(&[&printed[..], &["--rootfs", "/roots/r"]].concat());
    }
    // Gentoo's packages resolve against a root, and need no variant, which
    // says what the root was made from.
    let gentoo = ["--provision-gentoo", "amd64", "--print-plan"];
    let packages = ["--gentoo-install", "dev-vcs/git"];
    let root = ["--rootfs", "/roots/r"];
    run_options(&[&gentoo[..], &packages, &root].concat());

    for (args, expected) in [
        (&["--print-plan"][..], "requires --provision-debian"),
        (
            &["--print-plan", "--rootfs", "/r", "/bin/true"],
            "requires --provision-debian",
        ),
        (
            &["--print-plan", "--provision-tar", "/root.tar"],
            "cannot be used with --provision-tar",
        ),
        (
            &["--print-plan", "--provision-debian", "trixie", "/bin/true"],
            "takes no command",
        ),
        (
            &["--print-plan", "--provision-debian", "trixie", "--tmp"],
            "--tmp configures a launch",
        ),
        (
            &[
                "--print-plan",
                "--provision-debian",
                "trixie",
                "--debian-plan",
                "/plans/p",
            ],
            "cannot be used with --debian-plan",
        ),
        (
            &[&gentoo[..], &packages].concat(),
            "requires --rootfs to name a root that has its stage3",
        ),
        (&[&gentoo[..], &root].concat(), "requires --gentoo-install"),
    ] {
        let error = parse_error(args);
        assert!(error.contains(expected), "{args:?}: {error}");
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
fn remove_rootfs_takes_a_destination_in_either_form() {
    for args in [
        ["--remove-rootfs", "/var/lib/roots/trixie"].as_slice(),
        ["--remove-rootfs=/var/lib/roots/trixie"].as_slice(),
    ] {
        match parse_args(args).expect("the removal should parse") {
            Invocation::Remove(RemoveRequest { dest, map, removal }) => {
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
            Invocation::Remove(RemoveRequest { removal, .. }) => assert_eq!(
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
            Invocation::Remove(RemoveRequest { dest, removal, .. }) => {
                assert_eq!(dest, PathBuf::from("/var/cache/run-42"));
                assert_eq!(removal, Removal::OverlayUpper, "{args:?}");
            }
            _ => panic!("expected a removal for {args:?}"),
        }
    }
    match parse_args(&["--remove-overlay-upper", "/up", "--identity-map=single"])
        .expect("the removal should parse")
    {
        Invocation::Remove(RemoveRequest { map, .. }) => assert_eq!(map, IdentityMap::Single),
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
fn an_empty_value_is_refused_unless_it_says_something() {
    // A flag an empty value says something to: a variable set to nothing, and
    // no Landlock scope.
    let meant = ["--setenv", "--landlock-scope"];
    for flag in FLAGS.iter().filter(|flag| flag.arity() != Arity::Bare) {
        assert_eq!(flag.empty, meant.contains(&flag.long), "{}", flag.long);
        let values: &[&[&str]] = match flag.arity() {
            Arity::Two => &[&["", "x"], &["x", ""]],
            _ => &[&[""]],
        };
        // A flag of another mode follows the one that selects it.
        let selecting = FLAGS
            .iter()
            .find(|other| !flag.selects && other.selected() == flag.modes.first().copied());
        let mut mode = Vec::new();
        if let Some(selecting) = selecting {
            mode.push(selecting.long);
            mode.extend((selecting.arity() != Arity::Bare).then_some("x"));
        }
        for values in values.iter().filter(|_| !flag.empty) {
            let args = [&mode[..], &[flag.long], values].concat();
            assert_eq!(
                parse_error(&args),
                format!(
                    "{} requires {}, and was given an empty value, which is what an unset \
                     variable expands to",
                    flag.long, flag.needs,
                ),
                "{args:?}",
            );
        }
        if flag.arity() == Arity::One && !flag.empty {
            let joined = format!("{}=", flag.long);
            let args = [&mode[..], &[&joined]].concat();
            assert!(parse_error(&args).contains("an empty value"), "{args:?}");
        }
    }
    let options = run_options(&[
        "--host-rootfs",
        "--setenv",
        "EMPTY",
        "",
        "--landlock-scope=",
        "/bin/true",
    ]);
    assert_eq!(options.process.setenv, [("EMPTY".into(), "".into())]);
    assert_eq!(options.process.landlock_scope, Some(Vec::new()));
    // A list of separators alone keeps nothing either, and dropping every
    // capability has a flag of its own.
    let error = parse_error(&["--host-rootfs", "--keep-caps", ",", "/bin/true"]);
    assert!(error.contains("--drop-caps"), "{error}");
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

/// A number on the command line is spelled in digits, as the library's
/// grammars spell one: a leading `+`, which Rust's parsers take, is refused
/// by every flag that reads a number, as the same value without it is taken.
#[test]
fn a_number_on_the_command_line_takes_no_leading_plus() {
    let launch = |flags: &[&str]| {
        let mut args = vec!["--rootfs", "/r"];
        args.extend_from_slice(flags);
        args.extend(["--", "/bin/true"]);
        args.iter()
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>()
    };
    let bootstrap = |flags: &[&str]| {
        let mut args = vec!["--rootfs", "/roots/r"];
        args.extend_from_slice(flags);
        args.iter()
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>()
    };
    for (taken, refused) in [
        (launch(&["--timeout", "5"]), launch(&["--timeout", "+5"])),
        (
            launch(&["--netstack", "--netstack-mtu", "1500"]),
            launch(&["--netstack", "--netstack-mtu", "+1500"]),
        ),
        (
            launch(&["--netstack", "--netstack-host-port", "5432"]),
            launch(&["--netstack", "--netstack-host-port", "+5432"]),
        ),
        (
            launch(&["--netstack", "--netstack-publish", "8080", "80"]),
            launch(&["--netstack", "--netstack-publish", "+8080", "80"]),
        ),
        (
            launch(&["--landlock-connect", "443"]),
            launch(&["--landlock-connect", "+443"]),
        ),
        (
            launch(&["--run-as", "1000:1000:5"]),
            launch(&["--run-as", "+1000:1000:5"]),
        ),
        (
            launch(&["--run-as", "1000:1000:5"]),
            launch(&["--run-as", "1000:1000:+5"]),
        ),
        (
            launch(&["--identity-map", "uid=0:1000:1 gid=0:1000:1"]),
            launch(&["--identity-map", "uid=0:+1000:1 gid=0:1000:1"]),
        ),
        (
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=1 len=dword op=eq value=21523",
            ]),
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=+1 len=dword op=eq value=21523",
            ]),
        ),
        (
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=1 len=dword op=eq value=21523",
            ]),
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=1 len=dword op=eq value=+21523",
            ]),
        ),
        (
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=1 len=dword op=eq value=0x5413",
            ]),
            launch(&[
                "--seccomp-allow-rule",
                "ioctl arg=1 len=dword op=eq value=0x+5413",
            ]),
        ),
        (
            launch(&["--rlimit", "open-files=64"]),
            launch(&["--rlimit", "open-files=+64"]),
        ),
        (
            launch(&["--cgroup", "pids-max=64"]),
            launch(&["--cgroup", "pids-max=+64"]),
        ),
        (
            launch(&["--tmp-size", "4096"]),
            launch(&["--tmp-size", "+4096"]),
        ),
        (
            launch(&["--shm-size", "4096"]),
            launch(&["--shm-size", "+4096"]),
        ),
        (
            bootstrap(&["--provision-debian", "x", "--debian-source-date-epoch", "5"]),
            bootstrap(&[
                "--provision-debian",
                "x",
                "--debian-source-date-epoch",
                "+5",
            ]),
        ),
        (
            bootstrap(&[
                "--provision-gentoo",
                "amd64",
                "--gentoo-variant",
                "openrc",
                "--gentoo-max-pointer-age",
                "7",
            ]),
            bootstrap(&[
                "--provision-gentoo",
                "amd64",
                "--gentoo-variant",
                "openrc",
                "--gentoo-max-pointer-age",
                "+7",
            ]),
        ),
    ] {
        let taken: Vec<&str> = taken.iter().map(String::as_str).collect();
        let refused: Vec<&str> = refused.iter().map(String::as_str).collect();
        assert!(
            parse_args(&taken).is_ok(),
            "{taken:?}: {:?}",
            parse_args(&taken).err()
        );
        // The flag whose value carries the sign is the one the refusal names.
        let signed = refused
            .iter()
            .position(|arg| arg.contains('+'))
            .expect("a value with a sign");
        let error = parse_error(&refused);
        assert!(error.contains(refused[signed - 1]), "{refused:?}: {error}");
    }
}

#[test]
fn a_joined_value_that_is_not_utf8_reaches_its_flag() {
    use std::os::unix::ffi::OsStringExt;

    // A path is bytes, and a flag that takes one takes it joined as it takes
    // it separated, in every mode.
    let path = |bytes: &[u8]| PathBuf::from(OsString::from_vec(bytes.to_vec()));
    let line = |args: &[&[u8]]| {
        parse(args.iter().map(|arg| OsString::from_vec(arg.to_vec()))).expect("the line parses")
    };
    match line(&[
        b"--export-rootfs",
        b"/roots/r",
        b"--export-to=/out/\xff.tar",
    ]) {
        Invocation::Export(request) => {
            assert_eq!(request.dest, Some(path(b"/out/\xff.tar")));
        }
        _ => panic!("an export"),
    }
    match line(&[
        b"--rootfs=/roots/\xfe",
        b"--chdir=/work/\xfd",
        b"--",
        b"/bin/true",
    ]) {
        Invocation::Run(options) => {
            assert_eq!(options.rootfs, Some(path(b"/roots/\xfe")));
        }
        _ => panic!("a launch"),
    }
    // A flag whose value is text refuses one that is not, by its own name.
    let error = parse(
        [
            &b"--rootfs=/roots/r"[..],
            b"--timeout=\xff",
            b"--",
            b"/bin/true",
        ]
        .iter()
        .map(|arg| OsString::from_vec(arg.to_vec())),
    )
    .err()
    .expect("a number of seconds is text");
    assert!(error.contains("--timeout"), "{error}");
}

#[test]
fn a_tarball_takes_its_answer_to_a_member_whose_mode_and_list_disagree() {
    use ferroday_cage::provision::ListDisagreement;
    let line = |value: &str| {
        [
            "--rootfs",
            "/roots/r",
            "--provision-tar",
            "/a.tar",
            "--tar-list-disagreement",
            value,
            "--",
            "/bin/true",
        ]
        .map(str::to_string)
    };
    let answer = |value: &str| {
        let line = line(value);
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        run_options(&line).tar_list_disagreement
    };
    assert_eq!(answer("refuse"), Some(ListDisagreement::Refuse));
    assert_eq!(
        answer("leave-list-out"),
        Some(ListDisagreement::LeaveListOut)
    );
    assert_eq!(answer("list-wins"), Some(ListDisagreement::ListWins));
    let error = parse_error(&line("gnu").iter().map(String::as_str).collect::<Vec<_>>());
    assert!(
        error.contains("--tar-list-disagreement") && error.contains("\"gnu\""),
        "{error}"
    );
    let error = parse_error(&[
        "--rootfs",
        "/roots/r",
        "--tar-list-disagreement",
        "refuse",
        "--",
        "/bin/true",
    ]);
    assert!(
        error.contains("the --tar-* options require --provision-tar"),
        "{error}"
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
fn netstack_flags_flow_through_parse() {
    let options = run_options(&[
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
    ]);
    assert!(options.netstack);
    assert_eq!(
        options
            .netstack_cidr
            .map(|subnet| subnet.to_string())
            .as_deref(),
        Some("192.168.5.0/24")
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

/// Each mode's command line, with `{flag}` where [`flags_by_mode`] gives it
/// a flag: the launch without a root, with one, provisioning one of each
/// userland, with a network stack, and as a restriction, then every other
/// mode `fcage` has.
const MODE_COMMAND_LINES: &[&str] = &[
    "{flag} -- true",
    "--rootfs /roots/a {flag} -- true",
    "--rootfs /roots/a --provision-debian trixie {flag} -- true",
    "--rootfs /roots/a --provision-alpine v3.23 {flag} -- true",
    "--rootfs /roots/a --provision-gentoo amd64 --gentoo-variant openrc {flag} -- true",
    "--rootfs /roots/a --netstack {flag} -- true",
    "--restrict --landlock-ro /usr {flag} -- true",
    "--remove-rootfs /roots/a {flag}",
    "--remove-overlay-upper /roots/a {flag}",
    "--export-rootfs /roots/a {flag}",
    "--changes /upper --overlay-lower /lower {flag}",
    "--apply-changes /upper --overlay-lower /lower --to /dest {flag}",
    "--exec /run/session {flag} -- true",
    "--approve /run/ask {flag}",
    "--gentoo-variants amd64 {flag}",
    "--gentoo-packages amd64 --gentoo-binhost x86-64 {flag}",
    "--gentoo-installed /roots/a {flag}",
    "--gentoo-keyring-horizon {flag}",
    "--debian-keyring-horizon {flag}",
    "--host-report {flag}",
    "--apparmor-profile {flag}",
    "--print-profile --profile /etc/fcage/a.toml {flag}",
    "--help {flag}",
    "--version {flag}",
];

/// How [`flags_by_mode`] gives a mode's command line a flag.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Giving {
    /// The flag with a value it accepts, where the command line's `{flag}`
    /// is.
    After,
    /// The same, ahead of everything else, which is the pre-scan's half: a
    /// mode is found past the flags before it.
    Before,
    /// The flag's name with its last letter doubled, where `{flag}` is,
    /// which is the suggester's half: what a near miss of each flag is
    /// offered.
    Misspelled,
}

/// The variant an accepted command line parses as, as [`flags_by_mode`]
/// names it.
fn invocation_name(invocation: &Invocation) -> &'static str {
    match invocation {
        Invocation::Run(_) => "Run",
        Invocation::Remove(_) => "Remove",
        Invocation::GentooVariants(_) => "GentooVariants",
        Invocation::GentooPackages(_) => "GentooPackages",
        Invocation::GentooInstalled(_) => "GentooInstalled",
        Invocation::GentooKeyring => "GentooKeyring",
        Invocation::DebianKeyring(_) => "DebianKeyring",
        Invocation::HostReport(_) => "HostReport",
        Invocation::Export(_) => "Export",
        Invocation::Changes(_) => "Changes",
        Invocation::ApplyChanges(_) => "ApplyChanges",
        Invocation::Exec(_) => "Exec",
        Invocation::Approve(_) => "Approve",
        Invocation::Help => "Help",
        Invocation::Version => "Version",
        Invocation::AppArmorProfile => "AppArmorProfile",
        Invocation::PrintProfile(_) => "PrintProfile",
    }
}

/// `message` with each whole occurrence of `name` written as `placeholder`.
///
/// Whole, so that `--seccomp` is not found inside `--seccomp-relax`.
fn with_placeholder(message: &str, name: &str, placeholder: &str) -> String {
    let part_of_a_name = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut out = String::new();
    let mut rest = message;
    while let Some(at) = rest.find(name) {
        let after = &rest[at + name.len()..];
        let whole = !rest[..at].ends_with(part_of_a_name) && !after.starts_with(part_of_a_name);
        out.push_str(&rest[..at]);
        out.push_str(if whole { placeholder } else { name });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// What the parser answers for each flag given to `line` as `giving` says,
/// each answer followed by the flags that drew it, in the table's order.
/// The commonest answer counts its flags instead of listing them.
fn answers(line: &str, giving: Giving) -> String {
    let mut answers: Vec<(String, Vec<&str>)> = Vec::new();
    for flag in FLAGS {
        let misspelled = format!("{}{}", flag.long, &flag.long[flag.long.len() - 1..]);
        assert!(!fixture::is_flag(&misspelled), "{misspelled} is a flag");
        let given: Vec<String> = match giving {
            Giving::Misspelled => vec![misspelled.clone()],
            Giving::After | Giving::Before => {
                fixture::given(flag).into_iter().map(String::from).collect()
            }
        };
        let mut args: Vec<String> = Vec::new();
        if giving == Giving::Before {
            args.extend(given.iter().cloned());
        }
        for word in line.split_whitespace() {
            if word != "{flag}" {
                args.push(word.to_string());
            } else if giving != Giving::Before {
                args.extend(given.iter().cloned());
            }
        }
        let answer = match parse(args.iter().map(OsString::from)) {
            Ok(invocation) => format!("accepted as {}", invocation_name(&invocation)),
            Err(message) => {
                assert!(
                    !message.contains("{flag}") && !message.contains("{typo}"),
                    "{message}"
                );
                let message = with_placeholder(&message, &misspelled, "{typo}");
                let message = with_placeholder(&message, flag.long, "{flag}");
                format!("refused: {message:?}")
            }
        };
        match answers.iter_mut().find(|(seen, _)| *seen == answer) {
            Some((_, flags)) => flags.push(flag.long),
            None => answers.push((answer, vec![flag.long])),
        }
    }
    let most = answers.iter().map(|(_, flags)| flags.len()).max();
    // The first of the largest, so a tie is settled by the table's order.
    let commonest = answers
        .iter()
        .position(|(_, flags)| Some(flags.len()) == most);
    let mut out = String::new();
    for (at, (answer, flags)) in answers.iter().enumerate() {
        out.push_str(answer);
        out.push('\n');
        if Some(at) == commonest {
            out.push_str(&format!("    every other flag ({})\n", flags.len()));
        } else {
            for flag in flags {
                out.push_str(&format!("    {flag}\n"));
            }
        }
    }
    out
}

/// What the parser answers for every flag under every mode, as
/// `flags-by-mode.txt` holds it.
fn flags_by_mode() -> String {
    let mut out = String::from(
        "What fcage's parser answers for each flag under each mode, written by\n\
         args::tests::every_flag_is_answered_under_every_mode_as_recorded.\n\
         FERRODAY_CAGE_BLESS=1 rewrites it.\n\
         \n\
         Each section is a command line. {flag} is each flag in turn, with a\n\
         value it accepts and anything else it needs beside it; {typo} is its\n\
         name with the last letter doubled, which names no flag. Under each\n\
         answer are the flags that drew it, in the order --help lists them;\n\
         the commonest answer in a section counts its flags instead.\n",
    );
    for line in MODE_COMMAND_LINES {
        let rest: Vec<&str> = line
            .split_whitespace()
            .filter(|word| *word != "{flag}")
            .collect();
        let before_it = format!("{{flag}} {}", rest.join(" "));
        let after = answers(line, Giving::After);
        out.push_str(&format!("\n== fcage {line}\n"));
        out.push_str(&after);
        out.push_str(&format!("\n== fcage {before_it}\n"));
        let before = answers(line, Giving::Before);
        if before == after {
            out.push_str("the same answers as the section above\n");
        } else {
            out.push_str(&before);
        }
        out.push_str(&format!(
            "\n== fcage {}\n",
            line.replace("{flag}", "{typo}")
        ));
        out.push_str(&answers(line, Giving::Misspelled));
    }
    out
}

#[test]
fn every_flag_is_answered_under_every_mode_as_recorded() {
    // Each mode is a program of its own behind one name, with its own
    // vocabulary, so what a flag does is a question of the mode it is given
    // to. The file answers it for every flag in the table under every mode,
    // and records each refusal's words, so a change to a flag, to what a
    // mode takes, to the pre-scan that finds the mode, or to a suggestion
    // arrives as a diff of it.
    ferroday_cage_testkit::record::as_recorded(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/args/flags-by-mode.txt"),
        &flags_by_mode(),
    );
}

#[test]
fn a_launch_and_an_exec_are_tied_to_their_parent_when_asked() {
    let launch = |args: &[&str]| match parse_args(args).expect("the line parses") {
        Invocation::Run(options) => options.die_with_parent,
        _ => panic!("expected a launch"),
    };
    assert!(!launch(&["--rootfs", "/r", "--", "/c"]));
    assert!(launch(&["--die-with-parent", "--rootfs", "/r", "--", "/c"]));
    let exec = |args: &[&str]| match parse_args(args).expect("the line parses") {
        Invocation::Exec(request) => request.die_with_parent,
        _ => panic!("expected an exec"),
    };
    assert!(!exec(&["--exec", "/s", "--", "/c"]));
    assert!(exec(&["--exec", "/s", "--die-with-parent", "--", "/c"]));
}
