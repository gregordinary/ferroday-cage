use std::fs;

use super::*;
use crate::provision::rooted::scratch_tree;
use crate::scratch::Scratch;

/// A signed repository over the given mirror, suite, and components.
fn signed_repo(
    mirror: &str,
    suite: &str,
    components: &[&str],
    keyring: &[u8],
    name: Option<&str>,
) -> Repository {
    Repository {
        mirrors: vec![mirror.to_string()],
        suite: suite.to_string(),
        components: components.iter().map(|c| c.to_string()).collect(),
        trust: Trust::Signed(keyring.to_vec()),
        allow_stale: false,
        snapshots: Vec::new(),
        name: name.map(str::to_string),
    }
}

/// An increment's upper over a base, each a scratch tree, the base holding
/// `base_files` and the upper `upper_files` as the extraction left them,
/// and the upper opened over the base as a layer's host side opens it.
fn increment(
    tag: &str,
    base_files: &[(&str, &[u8])],
    upper_files: &[(&str, &[u8])],
) -> (Scratch, Scratch, Rooted) {
    let (base, base_tree) = scratch_tree("bootstrap", &format!("{tag}-base"));
    let (upper, upper_tree) = scratch_tree("bootstrap", &format!("{tag}-upper"));
    for (path, body) in base_files {
        base_tree.write(path, body).unwrap();
    }
    for (path, body) in upper_files {
        upper_tree.write(path, body).unwrap();
    }
    let tree = upper_tree.over(Some(&base_tree)).unwrap();
    (base, upper, tree)
}

#[test]
fn an_increment_keeps_the_programs_it_ships_through_the_waves() {
    // An increment upgrading dpkg and coreutils over an older base. Their
    // new programs are in the upper before the waves, as the extraction
    // left them, and the unpack wave lays them again over the stubs.
    let old_launcher: &[u8] = b"\x7fELF the base's start-stop-daemon\n";
    let new_launcher: &[u8] = b"\x7fELF the increment's start-stop-daemon\n";
    let old_chown: &[u8] = b"\x7fELF the base's chown\n";
    let new_chown: &[u8] = b"\x7fELF the increment's chown\n";
    let (_base, upper, tree) = increment(
        "upgrading-increment",
        &[
            (START_STOP_DAEMON, old_launcher),
            ("usr/bin/chown", old_chown),
            ("usr/bin/chgrp", old_chown),
        ],
        &[
            (START_STOP_DAEMON, new_launcher),
            ("usr/bin/chown", new_chown),
            ("usr/bin/chgrp", new_chown),
        ],
    );
    let stand_ins = StandIns { single: true };
    stand_ins.before_unpack(&tree).unwrap();
    // The unpack wave lays the packages' files again.
    for (path, body) in [
        (START_STOP_DAEMON, new_launcher),
        ("usr/bin/chown", new_chown),
        ("usr/bin/chgrp", new_chown),
    ] {
        tree.write(path, body).unwrap();
    }
    stand_ins.before_configure(&tree).unwrap();

    // The configure wave runs with every stand-in in place, the upgraded
    // chown included.
    let read = |path: &str| fs::read(upper.join(path)).unwrap();
    assert_eq!(read(START_STOP_DAEMON), START_STOP_DAEMON_STUB.as_bytes());
    assert_eq!(read("usr/bin/chown"), OWNERSHIP_STUB.as_bytes());
    assert_eq!(read("usr/bin/chgrp"), OWNERSHIP_STUB.as_bytes());

    stand_ins.restore(&tree).unwrap();
    // The increment's own programs, not the stubs and not the base's.
    assert_eq!(read(START_STOP_DAEMON), new_launcher);
    assert_eq!(read("usr/bin/chown"), new_chown);
    assert_eq!(read("usr/bin/chgrp"), new_chown);
    for path in [START_STOP_DAEMON, "usr/bin/chown", "usr/bin/chgrp"] {
        assert!(
            fs::symlink_metadata(upper.join(format!("{path}.fcage-real"))).is_err(),
            "{path} left its copy behind",
        );
    }
}

#[test]
fn an_increment_reveals_the_base_programs_it_does_not_ship() {
    // An increment shipping neither: the stubs shadow the base's programs
    // through the overlay while the waves run, twice over, and removing
    // them reveals the base's again.
    let (_base, upper, tree) = increment(
        "plain-increment",
        &[
            (START_STOP_DAEMON, b"\x7fELF the base's start-stop-daemon\n"),
            ("usr/bin/chown", b"\x7fELF the base's chown\n"),
        ],
        &[],
    );
    let stand_ins = StandIns { single: true };
    stand_ins.before_unpack(&tree).unwrap();
    stand_ins.before_configure(&tree).unwrap();
    assert_eq!(
        fs::read(upper.join("usr/bin/chown")).unwrap(),
        OWNERSHIP_STUB.as_bytes()
    );
    stand_ins.restore(&tree).unwrap();
    for path in [START_STOP_DAEMON, "usr/bin/chown", "usr/bin/chgrp"] {
        assert!(
            fs::symlink_metadata(upper.join(path)).is_err(),
            "the upper still shadows {path}",
        );
        assert!(fs::symlink_metadata(upper.join(format!("{path}.fcage-real"))).is_err());
    }

    // Under a range map the ownership tools are left alone.
    let (_base, upper, tree) = increment("range-map-increment", &[], &[]);
    let stand_ins = StandIns { single: false };
    stand_ins.before_unpack(&tree).unwrap();
    stand_ins.before_configure(&tree).unwrap();
    assert!(fs::symlink_metadata(upper.join("usr/bin/chown")).is_err());
    stand_ins.restore(&tree).unwrap();
}

#[test]
fn a_program_that_replaces_a_stub_survives_its_restore() {
    // A caller's pre-configure overlay, or a maintainer script, lays its
    // own program over a stand-in. It is kept, and the copy set aside goes.
    let (staging, tree) = scratch_tree("bootstrap", "replaced-stand-in");
    tree.write(START_STOP_DAEMON, b"\x7fELF the package's\n")
        .unwrap();
    stub_out(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).unwrap();
    tree.write(START_STOP_DAEMON, b"#!/bin/sh\n# the overlay's\n")
        .unwrap();
    restore_stubbed(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).unwrap();
    assert_eq!(
        fs::read(staging.join(START_STOP_DAEMON)).unwrap(),
        b"#!/bin/sh\n# the overlay's\n"
    );
    assert!(fs::symlink_metadata(staging.join(format!("{START_STOP_DAEMON}.fcage-real"))).is_err());
}

#[test]
fn the_daemon_launcher_is_a_stand_in_only_while_packages_configure() {
    // A maintainer script that starts its service with start-stop-daemon
    // rather than invoke-rc.d is not stopped by policy-rc.d, so the launcher
    // itself starts nothing until the configure wave is over, as under
    // debootstrap and mmdebstrap.
    let (staging, tree) = scratch_tree("bootstrap", "start-stop-daemon");
    let real = b"\x7fELF the real start-stop-daemon\n";
    tree.write(START_STOP_DAEMON, real).unwrap();

    stub_out(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).expect("diverted");
    assert_eq!(
        fs::read_to_string(staging.join(START_STOP_DAEMON)).unwrap(),
        START_STOP_DAEMON_STUB,
    );
    restore_stubbed(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).expect("restored");
    assert_eq!(fs::read(staging.join(START_STOP_DAEMON)).unwrap(), real);
    assert!(
        !staging
            .join(format!("{START_STOP_DAEMON}.fcage-real"))
            .exists()
    );

    // A root that never carried the launcher is not given the stand-in.
    let (staging, tree) = scratch_tree("bootstrap", "start-stop-daemon-absent");
    stub_out(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).expect("diverted");
    restore_stubbed(&tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB).expect("restored");
    assert!(fs::symlink_metadata(staging.join(START_STOP_DAEMON)).is_err());
}

#[test]
fn a_cancelled_bootstrap_stops_before_the_next_wave() {
    // A wave runs for minutes and is not interrupted once begun, so the
    // boundary before one is where a cancelled bootstrap stops, and it stops
    // before a sandbox is built for the wave.
    struct Stop;
    impl DebianObserver for Stop {
        fn cancelled(&mut self) -> bool {
            true
        }
    }
    let scratch = Scratch::for_test("bootstrap", "cancelled-wave");
    let wave = Configure {
        archives_host: &scratch.join("archives"),
        installables: &[],
        statoverride: &StatOverride::default(),
        identity_map: &IdentityMap::Single,
        id_mapper: None,
        env: &[],
        source_date_epoch: None,
    };
    let outcome = run_dpkg(
        "configure",
        &scratch.join("no-such-tree"),
        Rooting::Whole,
        &["--configure", "--pending"],
        &wave,
        &mut Stop,
    );
    assert!(
        matches!(outcome, Err(DebianError::Cancelled)),
        "{outcome:?}"
    );
}

#[test]
fn the_primary_sources_list_is_signed_by_the_trust_anchor() {
    // The primary owns sources.list and the canonical keyring path; the deb
    // line must carry a signed-by naming it, or apt would reject the release
    // for want of a trusted keyring.
    let (staging, tree) = scratch_tree("bootstrap", "sources-list");
    let primary = signed_repo(
        "http://deb.debian.org/debian",
        "trixie",
        &["main", "contrib"],
        b"keyring-bytes",
        None,
    );
    write_repository_sources(&tree, &[primary]).expect("the sources are written");

    // The keyring lands at the canonical anchor path.
    let anchor = staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/'));
    assert_eq!(
        fs::read(&anchor).expect("the anchor exists"),
        b"keyring-bytes",
    );
    let sources =
        fs::read_to_string(staging.join("etc/apt/sources.list")).expect("the sources.list exists");
    assert_eq!(
        sources,
        format!(
            "deb [signed-by={}] http://deb.debian.org/debian trixie main contrib\n",
            keyring_path(TRUST_ANCHOR_STEM)
        ),
    );
}

/// A primary verified against the embedded archive keyring, the default.
fn archive_repo() -> Repository {
    Repository {
        mirrors: vec!["http://deb.debian.org/debian".to_string()],
        suite: "trixie".to_string(),
        components: vec!["main".to_string()],
        trust: Trust::Archive,
        allow_stale: false,
        snapshots: Vec::new(),
        name: None,
    }
}

/// Records the keyring package in the tree's dpkg database at `status`,
/// owning `owns`, and lays its keyring where it ships one.
fn record_keyring_package(tree: &Rooted, status: &str, owns: &[&str]) {
    tree.write(
        STATUS,
        format!(
            "Package: base-files\nStatus: install ok installed\nVersion: 13.8\n\n\
                 Package: {ARCHIVE_KEYRING_PACKAGE}\nStatus: {status}\nVersion: 2025.1\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut list = String::from("/.\n/usr/share/keyrings\n");
    for path in owns {
        list.push_str(path);
        list.push('\n');
    }
    tree.write(
        format!("var/lib/dpkg/info/{ARCHIVE_KEYRING_PACKAGE}.list"),
        list.as_bytes(),
    )
    .unwrap();
    tree.write(
        keyring_path(PACKAGE_KEYRING_STEM),
        b"the keys the package keeps current",
    )
    .unwrap();
}

#[test]
fn a_default_primary_names_the_keyring_its_package_keeps_current() {
    // The archive rotates its signing keys and delivers new ones through
    // the keyring package's upgrades, so a root verified against the
    // embedded keyring names the package's file rather than a copy that
    // would never learn them, and writes nothing over it.
    let (staging, tree) = scratch_tree("bootstrap", "sources-archive-keyring");
    record_keyring_package(
        &tree,
        "install ok installed",
        &[&keyring_path(PACKAGE_KEYRING_STEM)],
    );

    write_repository_sources(&tree, &[archive_repo()]).expect("the sources are written");

    assert_eq!(
        fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
        format!(
            "deb [signed-by={}] http://deb.debian.org/debian trixie main\n",
            keyring_path(PACKAGE_KEYRING_STEM)
        ),
    );
    assert_eq!(
        fs::read(staging.join(keyring_path(PACKAGE_KEYRING_STEM).trim_start_matches('/'))).unwrap(),
        b"the keys the package keeps current",
        "the package's keyring is the package's",
    );
    assert!(
        fs::symlink_metadata(staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/')))
            .is_err(),
        "no copy of the keys is written",
    );
}

#[test]
fn a_status_reads_as_configured_by_its_flag_and_state_alone() {
    // The want is the administrator's intention, not the tree's contents:
    // a held package is as present as an installed one. Every reader of
    // the database answers with this one rule, so a bootstrap's own check
    // and a layered build's reading of its base cannot disagree.
    for status in [
        "install ok installed",
        "hold ok installed",
        "deinstall ok installed",
    ] {
        assert!(is_configured(status), "{status}");
    }
    for status in [
        "install ok unpacked",
        "install ok half-configured",
        "deinstall ok config-files",
        "install reinstreq installed",
        "install ok",
        "install ok installed extra",
    ] {
        assert!(!is_configured(status), "{status}");
    }

    // A bootstrap's verification asks the same question of the database.
    let (_staging, tree) = scratch_tree("bootstrap", "status-held");
    tree.write(
        STATUS,
        b"Package: held\nStatus: hold ok installed\n\n\
              Package: broken\nStatus: install reinstreq installed\n",
    )
    .unwrap();
    verify_installed(&tree, &["held".to_string()]).expect("a held package is installed");
    assert!(matches!(
        verify_installed(&tree, &["broken".to_string()]),
        Err(DebianError::NotConfigured { packages }) if packages == ["broken"],
    ));
}

#[test]
fn a_default_primary_without_the_keyring_package_gets_the_embedded_keyring() {
    // A root without apt holds no keyring package, or dpkg's records do not
    // say it ships the file a line would name. The embedded keyring is then
    // written at the private stem, so the line still verifies.
    let anchor = keyring_path(TRUST_ANCHOR_STEM);
    for (tag, status, owns) in [
        ("absent", None, &[][..]),
        (
            "unpacked",
            Some("install ok unpacked"),
            &[&*keyring_path(PACKAGE_KEYRING_STEM)][..],
        ),
        (
            "unowned",
            Some("install ok installed"),
            &["/usr/share/keyrings/other.pgp"][..],
        ),
    ] {
        let (staging, tree) = scratch_tree("bootstrap", &format!("sources-archive-{tag}"));
        match status {
            Some(status) => record_keyring_package(&tree, status, owns),
            None => tree
                .write(
                    STATUS,
                    b"Package: base-files\nStatus: install ok installed\n",
                )
                .unwrap(),
        }

        write_repository_sources(&tree, &[archive_repo()]).expect("the sources are written");

        assert_eq!(
            fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
            format!("deb [signed-by={anchor}] http://deb.debian.org/debian trixie main\n"),
            "{tag}",
        );
        assert_eq!(
            fs::read(staging.join(anchor.trim_start_matches('/'))).unwrap(),
            super::super::EMBEDDED_KEYRING,
            "{tag}",
        );
    }
}

#[test]
fn a_callers_keyring_stays_at_the_private_stem_beside_the_package() {
    // A caller's keyring is the caller's to rotate, and the package's
    // upgrades must not replace it, so it is written where no package
    // writes even when the keyring package is installed.
    let (staging, tree) = scratch_tree("bootstrap", "sources-caller-keyring");
    record_keyring_package(
        &tree,
        "install ok installed",
        &[&keyring_path(PACKAGE_KEYRING_STEM)],
    );
    let primary = signed_repo(
        "http://deb.debian.org/debian",
        "trixie",
        &["main"],
        b"the caller's keys",
        None,
    );

    write_repository_sources(&tree, &[primary]).expect("the sources are written");

    let anchor = keyring_path(TRUST_ANCHOR_STEM);
    assert_eq!(
        fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
        format!("deb [signed-by={anchor}] http://deb.debian.org/debian trixie main\n"),
    );
    assert_eq!(
        fs::read(staging.join(anchor.trim_start_matches('/'))).unwrap(),
        b"the caller's keys",
    );
    assert_eq!(
        fs::read(staging.join(keyring_path(PACKAGE_KEYRING_STEM).trim_start_matches('/'))).unwrap(),
        b"the keys the package keeps current",
    );
}

#[test]
fn an_additional_signed_repository_writes_its_own_entry_and_anchor() {
    // The second repository writes a named sources.list.d entry signed by
    // its own keyring, distinct from the primary's anchor.
    let (staging, tree) = scratch_tree("bootstrap", "sources-additional");
    let primary = signed_repo(
        "http://deb.debian.org/debian",
        "trixie",
        &["main"],
        b"archive-keyring",
        None,
    );
    let feature = signed_repo(
        "https://features.example/debian",
        "trixie",
        &["main"],
        b"feature-keyring",
        Some("features"),
    );
    write_repository_sources(&tree, &[primary, feature]).expect("the sources are written");

    let entry = fs::read_to_string(staging.join("etc/apt/sources.list.d/features.list"))
        .expect("the additional entry exists");
    assert_eq!(
        entry,
        "deb [signed-by=/usr/share/keyrings/features.gpg] \
             https://features.example/debian trixie main\n",
    );
    assert_eq!(
        fs::read(staging.join("usr/share/keyrings/features.gpg")).expect("the keyring exists"),
        b"feature-keyring",
    );
}

#[test]
fn an_unsigned_repository_writes_a_trusted_line_and_no_keyring() {
    // A trust_unsigned repository writes [trusted=yes] and lays down no
    // keyring, apt's posture for a source under the caller's control.
    let (staging, tree) = scratch_tree("bootstrap", "sources-unsigned");
    let primary = signed_repo(
        "http://deb.debian.org/debian",
        "trixie",
        &["main"],
        b"archive-keyring",
        None,
    );
    let local = Repository {
        mirrors: vec!["https://debs.example/local".to_string()],
        suite: "trixie".to_string(),
        components: vec!["main".to_string()],
        trust: Trust::Unsigned,
        allow_stale: false,
        snapshots: Vec::new(),
        name: Some("local".to_string()),
    };
    write_repository_sources(&tree, &[primary, local]).expect("the sources are written");

    let entry = fs::read_to_string(staging.join("etc/apt/sources.list.d/local.list"))
        .expect("the local entry exists");
    assert_eq!(
        entry,
        "deb [trusted=yes] https://debs.example/local trixie main\n",
    );
    assert!(
        !staging.join("usr/share/keyrings/local.gpg").exists(),
        "an unsigned repository writes no keyring",
    );
}

#[test]
fn a_repository_on_a_host_path_writes_no_source() {
    // A file:// URL names a directory on the host the bootstrap ran on,
    // which a sandbox rooted at the finished tree does not see, and an
    // unreachable source fails every apt-get update there. Neither its
    // line nor its keyring is written; the other sources are.
    let (staging, tree) = scratch_tree("bootstrap", "sources-host-path");
    let primary = signed_repo(
        "http://deb.debian.org/debian",
        "trixie",
        &["main"],
        b"archive-keyring",
        None,
    );
    let pool = Repository {
        mirrors: vec!["file:///srv/local-debs".to_string()],
        suite: "trixie".to_string(),
        components: vec!["main".to_string()],
        trust: Trust::Unsigned,
        allow_stale: false,
        snapshots: Vec::new(),
        name: Some("local".to_string()),
    };
    let signed_pool = signed_repo(
        "FILE:///srv/signed-debs",
        "trixie",
        &["main"],
        b"pool-keyring",
        Some("signed"),
    );
    write_repository_sources(&tree, &[primary, pool, signed_pool])
        .expect("the sources are written");

    assert!(staging.join("etc/apt/sources.list").is_file());
    for absent in [
        "etc/apt/sources.list.d/local.list",
        "etc/apt/sources.list.d/signed.list",
        "usr/share/keyrings/signed.gpg",
    ] {
        assert!(
            fs::symlink_metadata(staging.join(absent)).is_err(),
            "{absent}"
        );
    }

    // A primary on a host path leaves the root no sources.list at all.
    let (staging, tree) = scratch_tree("bootstrap", "sources-host-path-primary");
    let primary = signed_repo("file:///srv/mirror", "trixie", &["main"], b"k", None);
    write_repository_sources(&tree, &[primary]).expect("the sources are written");
    assert!(fs::symlink_metadata(staging.join("etc/apt/sources.list")).is_err());
    assert!(
        fs::symlink_metadata(staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/')))
            .is_err()
    );
}

#[test]
fn a_repository_allowing_a_stale_release_lets_the_roots_apt_read_one() {
    // The bootstrap accepted the snapshot's expired release, so the root's
    // apt is told to as well, or its first update refuses the release the
    // root was built from.
    let (staging, tree) = scratch_tree("bootstrap", "sources-stale");
    let mut primary = signed_repo(
        "http://snapshot.debian.org/archive/debian/20250101T000000Z",
        "trixie",
        &["main"],
        b"keyring-bytes",
        None,
    );
    primary.allow_stale = true;
    write_repository_sources(&tree, &[primary]).expect("the sources are written");
    assert_eq!(
        fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
        format!(
            "deb [signed-by={} check-valid-until=no] \
                 http://snapshot.debian.org/archive/debian/20250101T000000Z trixie main\n",
            keyring_path(TRUST_ANCHOR_STEM)
        ),
    );
}

#[test]
fn the_single_identity_apt_config_runs_methods_as_root() {
    // Under the single-identity map apt cannot drop to _apt, so the
    // written config points its sandbox user at root instead.
    let (staging, tree) = scratch_tree("bootstrap", "apt-sandbox-user");
    write_apt_sandbox_user(&tree).expect("the apt config is written");

    let conf = fs::read_to_string(staging.join("etc/apt/apt.conf.d/00fcage-single-identity"))
        .expect("the apt config exists");
    assert_eq!(conf, "APT::Sandbox::User \"root\";\n");
}

#[test]
fn a_planted_link_cannot_redirect_a_host_side_step_out_of_the_tree() {
    // Most host-side steps run after a wave has executed every selected
    // package's maintainer scripts inside a cage rooted at the tree, so a
    // script is free to leave an absolute link where one of them writes.
    // The write must land in the tree, and the host file it names must be
    // untouched.
    let (staging, tree) = scratch_tree("bootstrap", "planted-link");
    let victim = staging.join("victim");
    fs::write(&victim, b"host contents\n").unwrap();
    for path in [
        "etc/apt/sources.list",
        "usr/sbin/policy-rc.d",
        "usr/bin/awk",
    ] {
        let planted = staging.join(path);
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
    }

    let primary = signed_repo(
        "https://deb.example/debian",
        "trixie",
        &["main"],
        b"anchor",
        None,
    );
    write_repository_sources(&tree, &[primary]).expect("the sources are written");
    symlink_awk(&tree).expect("the awk shim is linked");
    remove_policy_rc_d(&tree).expect("the policy is removed");

    assert_eq!(
        fs::read(&victim).unwrap(),
        b"host contents\n",
        "a step wrote through the planted link",
    );
    let sources = staging.join("etc/apt/sources.list");
    assert!(
        !fs::symlink_metadata(&sources)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&sources).unwrap(),
        format!(
            "deb [signed-by={}] https://deb.example/debian trixie main\n",
            keyring_path(TRUST_ANCHOR_STEM)
        ),
    );
    assert_eq!(
        fs::read_link(staging.join("usr/bin/awk")).unwrap(),
        Path::new("mawk"),
    );
    assert!(fs::symlink_metadata(staging.join("usr/sbin/policy-rc.d")).is_err());
}

/// What `systemd-sysusers` writes for an account it creates under an epoch
/// in 1970's first day, beside what shadow's `useradd` writes for one, and
/// a package's own account that ships with no date.
const DAY_ZERO_SHADOW: &[u8] = b"root:*::0:99999:7:::\n\
        systemd-network:!*:0::::::\n\
        _apt:!::0:99999:7:::\n";

#[test]
fn the_first_day_of_1970_is_recorded_as_no_date_whatever_wrote_it() {
    // A zero demands a new password at the next login, which is not what
    // the epoch meant; useradd leaves the field empty for the same day.
    for epoch in [0, 86_399] {
        let (staging, tree) = scratch_tree("bootstrap", "day-zero");
        for path in accounts::SHADOW {
            tree.write_mode(path, DAY_ZERO_SHADOW, 0o640).unwrap();
        }
        date_accounts(&tree, &accounts::Dates::new(), epoch).expect("the accounts are dated");
        for path in accounts::SHADOW {
            assert_eq!(
                fs::read(staging.join(path)).unwrap(),
                b"root:*::0:99999:7:::\nsystemd-network:!*:::::::\n_apt:!::0:99999:7:::\n",
                "{path} under {epoch}",
            );
        }
    }
}

#[test]
fn a_zero_is_a_date_only_under_the_epoch_whose_day_it_is() {
    // Under any later epoch every tool wrote that day itself, so a zero
    // the run wrote is a script's demand for a new password, and is kept.
    let (staging, tree) = scratch_tree("bootstrap", "day-zero-later-epoch");
    tree.write_mode("etc/shadow", DAY_ZERO_SHADOW, 0o640)
        .unwrap();
    date_accounts(&tree, &accounts::Dates::new(), 86_400).expect("nothing to date");
    assert_eq!(
        fs::read(staging.join("etc/shadow")).unwrap(),
        DAY_ZERO_SHADOW
    );

    // And a zero the run found, in a layered build's base, is the base's
    // own whatever the epoch.
    let (_base_dir, base) = scratch_tree("bootstrap", "day-zero-base");
    base.write("etc/shadow", b"root:*:0:0:99999:7:::\n")
        .unwrap();
    let (upper_dir, upper) = scratch_tree("bootstrap", "day-zero-upper");
    let found = found_dates(Some(0), &upper, Some(&base))
        .expect("the accounts read")
        .expect("an epoch was given");
    upper
        .write(
            "etc/shadow",
            b"root:*:0:0:99999:7:::\nsystemd-network:!*:0::::::\n",
        )
        .unwrap();
    date_accounts(&upper, &found, 0).expect("the accounts are dated");
    assert_eq!(
        fs::read(upper_dir.join("etc/shadow")).unwrap(),
        b"root:*:0:0:99999:7:::\nsystemd-network:!*:::::::\n",
    );
    assert_eq!(found_dates(None, &upper, Some(&base)).unwrap(), None);
}

#[test]
fn the_run_state_is_cleared_and_the_machine_id_emptied() {
    // What the waves left of their own run: two logs, the ldconfig cache,
    // and the two copies of a machine id the scripts generated.
    let (staging, tree) = scratch_tree("bootstrap", "run-state");
    let id = b"bab73fe9c7e4506ef70334906ab8378f\n";
    for path in RUN_RECORDS {
        tree.write(path, b"recorded during the run\n").unwrap();
    }
    tree.write(DBUS_MACHINE_ID, id).unwrap();
    tree.write_mode(MACHINE_ID, id, 0o444).unwrap();
    let written = fs::metadata(staging.join(MACHINE_ID)).unwrap();

    clear_run_state(&tree).expect("the run state is cleared");

    for path in RUN_RECORDS.into_iter().chain([DBUS_MACHINE_ID]) {
        assert!(
            fs::symlink_metadata(staging.join(path)).is_err(),
            "{path} is removed",
        );
    }
    // The system's id is kept as a file, empty, so the machine the root is
    // deployed to generates its own. It is the file the script wrote,
    // emptied in place: read-only, as `systemd` writes it, and the same
    // inode, so its owner and group are the ones the script left.
    let machine_id = staging.join(MACHINE_ID);
    assert_eq!(fs::read(&machine_id).unwrap(), b"");
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let emptied = fs::metadata(&machine_id).unwrap();
    assert_eq!(emptied.permissions().mode() & 0o7777, 0o444);
    assert_eq!(emptied.ino(), written.ino());
}

#[test]
fn a_machine_id_grown_without_writing_is_emptied_without_being_read() {
    // A script can make the id enormous for nothing, since a sparse file
    // takes no space. Emptying asks the file's size, never its contents.
    let (staging, tree) = scratch_tree("bootstrap", "machine-id-sparse");
    tree.write_mode(MACHINE_ID, b"", 0o444).unwrap();
    let machine_id = staging.join(MACHINE_ID);
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&machine_id, fs::Permissions::from_mode(0o644)).unwrap();
    fs::File::options()
        .write(true)
        .open(&machine_id)
        .unwrap()
        .set_len(1 << 40)
        .unwrap();

    clear_run_state(&tree).expect("the run state is cleared");

    assert_eq!(fs::metadata(&machine_id).unwrap().len(), 0);
}

#[test]
fn a_layered_upper_keeps_the_whiteouts_its_run_left() {
    // In an overlay upper, a whiteout is the run having deleted the base's
    // copy. Removing it, or emptying through it, would bring the base's
    // copy back through the overlay.
    let (staging, tree) = scratch_tree("bootstrap", "run-state-whiteouts");
    let mut whiteouts = Vec::new();
    for path in RUN_RECORDS.into_iter().chain([DBUS_MACHINE_ID, MACHINE_ID]) {
        let at = staging.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        if !ferroday_cage_testkit::overlay::whiteout(&at) {
            return;
        }
        whiteouts.push(at);
    }

    clear_run_state(&tree).expect("the run state is cleared");

    for at in whiteouts {
        let kept = fs::symlink_metadata(&at).expect("the whiteout is kept");
        assert!(
            std::os::unix::fs::FileTypeExt::is_char_device(&kept.file_type()),
            "{}",
            at.display(),
        );
    }
}

#[test]
fn a_root_without_a_machine_id_is_not_given_one() {
    // A root without systemd carries no machine id, and clearing the run's
    // state creates none; an already-empty one is not rewritten.
    let (staging, tree) = scratch_tree("bootstrap", "no-machine-id");
    clear_run_state(&tree).expect("an absent state clears");
    assert!(fs::symlink_metadata(staging.join(MACHINE_ID)).is_err());

    tree.write_mode(MACHINE_ID, b"", 0o644).unwrap();
    clear_run_state(&tree).expect("an empty id clears");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(staging.join(MACHINE_ID))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o644,
        "an empty id is left as it stands",
    );
}

#[test]
fn a_link_at_a_run_record_cannot_reach_out_of_the_tree() {
    // The cleanup runs after every maintainer script, so a script can leave
    // a link at any of the paths it clears. A link at a record is removed as
    // the name it is; a link at the machine id is not an id the run
    // generated, and the file it names is not emptied through it.
    let (staging, tree) = scratch_tree("bootstrap", "run-state-links");
    let victim = staging.join("victim");
    fs::write(&victim, b"host contents\n").unwrap();
    for path in ["var/log/dpkg.log", MACHINE_ID] {
        let planted = staging.join(path);
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
    }

    clear_run_state(&tree).expect("the run state is cleared");

    assert_eq!(fs::read(&victim).unwrap(), b"host contents\n");
    assert!(fs::symlink_metadata(staging.join("var/log/dpkg.log")).is_err());
    assert_eq!(fs::read_link(staging.join(MACHINE_ID)).unwrap(), victim);
}

#[test]
fn a_named_pipe_at_the_machine_id_does_not_stall_the_cleanup() {
    // The cleanup reads the machine id after every maintainer script has
    // run, and a script can leave a named pipe there, which a plain open
    // for reading waits on for a writer. The cleanup answers at once and
    // leaves the pipe alone, as it leaves anything that is not an id.
    let (staging, tree) = scratch_tree("bootstrap", "machine-id-fifo");
    let pipe = staging.join(MACHINE_ID);
    fs::create_dir_all(pipe.parent().unwrap()).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &pipe,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();

    let (answer, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = answer.send(clear_run_state(&tree).is_ok());
    });
    assert!(
        answered
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the cleanup answers rather than waiting for a writer"),
        "the cleanup succeeds",
    );
    use std::os::unix::fs::FileTypeExt;
    assert!(fs::symlink_metadata(&pipe).unwrap().file_type().is_fifo());
}

#[test]
fn a_link_in_the_base_cannot_leak_a_host_file_into_the_increment() {
    // The base of a layered build is a caller-supplied tree whose
    // statoverride is read and carried into the upper. A link there would
    // otherwise make the read an arbitrary host-file read, published in the
    // tree the caller exports.
    let (base, _) = scratch_tree("bootstrap", "delta-base");
    let (upper, upper_tree) = scratch_tree("bootstrap", "delta-upper");
    let secret = base.join("secret");
    fs::write(&secret, b"root root 4755 /host/secret\n").unwrap();
    fs::create_dir_all(base.join("var/lib/dpkg")).unwrap();
    std::os::unix::fs::symlink(&secret, base.join(STATOVERRIDE)).unwrap();

    let mut delta = StatOverride::default();
    delta.record(0o2755, "/usr/bin/new".to_string());
    let err = write_delta_statoverride(&base, &upper_tree, &delta)
        .expect_err("a link at the base's statoverride is not read through");
    assert!(matches!(err, DebianError::Io { .. }));
    assert!(!upper.join(STATOVERRIDE).exists());
}

#[test]
fn a_path_recorded_twice_produces_one_record() {
    // dpkg treats two records for one path as an unrecoverable fatal error:
    // `dpkg-statoverride --list` aborts, and with it every dpkg wave that
    // follows the file being written. Two packages shipping one path, or one
    // data.tar listing it twice, is reachable without anything malformed, so
    // the second record supersedes the first rather than joining it — the
    // extraction's own last-wins rule, describing the file that survived.
    let mut overrides = StatOverride::default();
    overrides.record(0o2755, "/usr/bin/x".to_string());
    overrides.record(0o4755, "/usr/bin/x".to_string());
    assert_eq!(overrides.render(), "root root 4755 /usr/bin/x\n");
}

#[test]
fn records_are_rendered_in_path_order() {
    // The file is then a function of what was extracted rather than of the
    // order it was extracted in.
    let mut overrides = StatOverride::default();
    for path in ["/var/log/x", "/usr/bin/a", "/etc/z"] {
        overrides.record(0o2755, path.to_string());
    }
    assert_eq!(
        overrides.render(),
        "root root 2755 /etc/z\nroot root 2755 /usr/bin/a\nroot root 2755 /var/log/x\n",
    );
    // Nothing recorded is an empty file, not a blank line.
    assert_eq!(StatOverride::default().render(), "");
}

#[test]
fn a_base_statoverride_is_carried_and_the_increment_wins() {
    // The upper's file shadows the base's through the overlay, so it has to
    // hold the base's records too. Where both name a path the increment's
    // record is the one that describes what the merged view shows — and it
    // has to appear once, whatever the base said.
    let base = "root root 2755 /usr/bin/shared\n\
                    games games 2755 /usr/games/keep\n\
                    \n\
                    not-a-record\n";
    let mut delta = StatOverride::default();
    delta.record(0o4755, "/usr/bin/shared".to_string());
    delta.record(0o2755, "/usr/bin/new".to_string());

    let mut merged = StatOverride::read(base);
    merged.layer(&delta);
    assert_eq!(
        merged.render(),
        "root root 2755 /usr/bin/new\n\
             root root 4755 /usr/bin/shared\n\
             games games 2755 /usr/games/keep\n",
    );
}

#[test]
fn a_failing_wave_names_the_packages_dpkg_listed() {
    // The shape dpkg writes to stderr when a wave fails: the per-package
    // error, then the summary list the name comes out of.
    let stderr = "dpkg: error processing package systemd (--configure):\n \
             installed systemd package post-installation script subprocess \
             returned error exit status 73\n\
             Errors were encountered while processing:\n \
             systemd\n udev\n initramfs-tools-core\n";
    assert_eq!(
        failed_packages(stderr.as_bytes()),
        ["systemd", "udev", "initramfs-tools-core"],
    );
}

#[test]
fn a_wave_that_named_no_package_reports_none() {
    // dpkg exits non-zero for reasons no package owns, and an empty list is
    // the honest answer rather than a guess at one.
    assert!(failed_packages(b"dpkg: error: cannot access archives\n").is_empty());
    assert!(failed_packages(b"").is_empty());
}

#[test]
fn the_last_list_wins_over_one_a_nested_dpkg_left() {
    // A maintainer script may run dpkg itself, on the stderr it inherited,
    // so a summary can precede the one the wave ends with. The wave's own
    // is the later one.
    let stderr = "Errors were encountered while processing:\n nested\n\
             Setting up udev ...\n\
             Errors were encountered while processing:\n udev\n";
    assert_eq!(failed_packages(stderr.as_bytes()), ["udev"]);
}

#[test]
fn a_name_a_maintainer_script_wrote_reaches_the_error_with_its_control_characters_escaped() {
    // A script writes to the stderr the list is read from, so it can write
    // a list of its own, and the last list wins.
    let hostile = crate::failure::hostile::TEXT;
    let stderr = format!("Errors were encountered while processing:\n {hostile}\n");
    let failed = DebianError::Configure {
        wave: "configure",
        status: crate::ExitStatus::exited(1),
        packages: failed_packages(stderr.as_bytes()),
    };
    crate::failure::hostile::assert_escaped(&failed.to_string());
}

#[test]
fn a_record_path_may_carry_a_space() {
    // dpkg's fourth field runs to the end of the line, so a path with a
    // space in it is one record and not a malformed two.
    assert_eq!(
        record_path("root root 2755 /usr/lib/my tool"),
        Some("/usr/lib/my tool"),
    );
    assert_eq!(record_path("root root 2755"), None);
    assert_eq!(record_path(""), None);
}
