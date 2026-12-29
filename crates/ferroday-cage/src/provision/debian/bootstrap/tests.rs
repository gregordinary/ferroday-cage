use std::fs;

use ferroday_cage_testkit::scratch::Scratch;
use ferroday_cage_testkit::tar::Tar;

use super::*;
use crate::IdentityMap;
use crate::provision::debian::repository::fixture::signed_repo;
#[cfg(feature = "subid")]
use crate::provision::extract::{Extraction, Placement};
use crate::provision::layer::scratch_tree;
#[cfg(feature = "subid")]
use crate::provision::stated::{StatedOwner, StatedOwners};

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
fn a_policy_the_root_ships_or_the_overlay_lays_is_kept() {
    // The stand-in forbids every service start while packages configure, and
    // leaves the root's own policy as it found it: one a package ships is put
    // back, one the caller's overlay lays over the stand-in stays, and a root
    // with neither is given none.
    let shipped: &[u8] = b"#!/bin/sh\n# the package's\nexit 0\n";
    let laid: &[u8] = b"#!/bin/sh\n# the overlay's\nexit 104\n";
    let stand_ins = StandIns { single: false };
    for (tag, package, overlay) in [
        ("shipped", Some(shipped), None),
        ("laid", None, Some(laid)),
        ("both", Some(shipped), Some(laid)),
        ("neither", None, None),
    ] {
        let (staging, tree) = scratch_tree("bootstrap", &format!("policy-{tag}"));
        let policy = || fs::read(staging.join(POLICY_RC_D)).ok();
        // As the extraction leaves the package's, and the unpack wave again.
        let unpack = || {
            if let Some(body) = package {
                tree.write(POLICY_RC_D, body).unwrap();
            }
        };
        unpack();
        stand_ins.before_unpack(&tree).unwrap();
        assert_eq!(policy().as_deref(), Some(POLICY_RC_D_STUB.as_bytes()));
        unpack();
        stand_ins.before_configure(&tree).unwrap();
        assert_eq!(policy().as_deref(), Some(POLICY_RC_D_STUB.as_bytes()));
        if let Some(body) = overlay {
            tree.write(POLICY_RC_D, body).unwrap();
        }
        stand_ins.restore(&tree).unwrap();
        assert_eq!(policy().as_deref(), overlay.or(package), "{tag}");
        assert!(
            fs::symlink_metadata(staging.join(format!("{POLICY_RC_D}.fcage-real"))).is_err(),
            "{tag} left its copy behind",
        );
    }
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
        stated: &[],
        ownership: &Ownership::default(),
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
    let installed = installed_packages(&tree).expect("the database reads");
    verify_installed(&installed, ["held"]).expect("a held package is installed");
    assert!(matches!(
        verify_installed(&installed, ["broken"]),
        Err(DebianError::NotConfigured { packages }) if packages == ["broken"],
    ));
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
    write_repository_sources(&tree, &[primary], &HashSet::new()).expect("the sources are written");
    symlink_awk(&tree).expect("the awk shim is linked");
    let stand_ins = StandIns { single: false };
    stand_ins.before_unpack(&tree).expect("the stand-ins go in");
    stand_ins.restore(&tree).expect("the stand-ins come out");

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
    // The link is the program the root holds there, set aside and put back.
    assert_eq!(
        fs::read_link(staging.join(POLICY_RC_D)).unwrap(),
        victim.as_path(),
    );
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
        for path in shadow::SHADOW {
            tree.write_mode(path, DAY_ZERO_SHADOW, 0o640).unwrap();
        }
        date_accounts(&tree, &shadow::Dates::new(), epoch).expect("the accounts are dated");
        for path in shadow::SHADOW {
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
    date_accounts(&tree, &shadow::Dates::new(), 86_400).expect("nothing to date");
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
        failed_packages(stderr.as_bytes(), &[]),
        ["systemd", "udev", "initramfs-tools-core"],
    );
}

#[test]
fn a_wave_that_named_no_package_reports_none() {
    // dpkg exits non-zero for reasons no package owns, and an empty list is
    // the honest answer rather than a guess at one.
    assert!(failed_packages(b"dpkg: error: cannot access archives\n", &[]).is_empty());
    assert!(failed_packages(b"", &[]).is_empty());
}

#[test]
fn a_package_given_as_an_archive_is_named_rather_than_its_path() {
    // dpkg 1.22 lists the path it was given for a package that `--unpack` or
    // `--install` failed on, and the name for one that `--configure` did.
    let installables = [
        ("tool", "/fcage-debs/0a1b.deb"),
        ("udev", "/fcage-debs/2c3d.deb"),
    ]
    .map(|(name, path)| Installable {
        name: name.to_string(),
        deb_path: path.to_string(),
        digests: crate::provision::debian::digests::Digests::new(Some("0".repeat(64)), None)
            .expect("a digest"),
        checked: None,
    });
    let stderr = "Errors were encountered while processing:\n /fcage-debs/2c3d.deb\n tool\n";
    assert_eq!(
        failed_packages(stderr.as_bytes(), &installables),
        ["udev", "tool"],
    );
}

#[test]
fn the_last_list_wins_over_one_a_nested_dpkg_left() {
    // A maintainer script may run dpkg itself, on the stderr it inherited,
    // so a summary can precede the one the wave ends with. The wave's own
    // is the later one.
    let stderr = "Errors were encountered while processing:\n nested\n\
             Setting up udev ...\n\
             Errors were encountered while processing:\n udev\n";
    assert_eq!(failed_packages(stderr.as_bytes(), &[]), ["udev"]);
}

#[test]
fn a_name_a_maintainer_script_wrote_reaches_the_error_with_its_control_characters_escaped() {
    // A script writes to the stderr the list is read from, so it can write
    // a list of its own, and the last list wins.
    let hostile = ferroday_cage_testkit::hostile::TEXT;
    let stderr = format!("Errors were encountered while processing:\n {hostile}\n");
    let failed = DebianError::Configure {
        wave: "configure",
        status: crate::ExitStatus::exited(1),
        packages: failed_packages(stderr.as_bytes(), &[]),
    };
    ferroday_cage_testkit::hostile::assert_escaped(&failed.to_string());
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

/// A package named `tool` whose control archive lists `conffiles`, and whose
/// files are `data`'s.
fn deb_with_conffiles(conffiles: &str, data: &mut Tar) -> Vec<u8> {
    let control = "Package: tool\nVersion: 1.0\nArchitecture: all\n\
                   Maintainer: nobody <nobody@example.org>\nDescription: a test\n";
    let control_tar = Tar::new()
        .file("./control", 0o644, control.as_bytes())
        .file("./conffiles", 0o644, conffiles.as_bytes())
        .finish();
    ferroday_cage_testkit::deb::package(&control_tar, &data.finish())
}

/// Runs the host's own dpkg over the root at `root`, as root of a sandbox
/// under `map` with the host's root filesystem and `work`, which holds the root
/// and the packages.
///
/// The packages carry no maintainer script, so dpkg has nothing to run inside
/// the root and the root needs no files of its own.
fn host_dpkg(work: &Path, root: &Path, map: &IdentityMap, args: &[&str]) {
    let cage = crate::Cage::builder()
        .host_rootfs()
        .bind(work, work)
        .identity_map(map.clone())
        .stdin(crate::Stdio::Null)
        .command("/usr/bin/dpkg")
        .arg(format!("--root={}", root.display()))
        .args(args)
        .build()
        .expect("the sandbox builds");
    let output = cage.output().expect("dpkg runs");
    assert!(
        output.status.success(),
        "dpkg {args:?}: {:?}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// A root in `work` with an empty dpkg database, as the extraction leaves one.
fn root_with_database(work: &Path) -> std::path::PathBuf {
    let root = work.join("root");
    for dir in ["etc", "var/lib/dpkg/info", "var/lib/dpkg/updates"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    for file in [STATUS, "var/lib/dpkg/available"] {
        fs::write(root.join(file), b"").unwrap();
    }
    root
}

/// Whether the host has a dpkg to run in a sandbox of its own, reporting the
/// skip where it has not.
fn host_has_dpkg() -> bool {
    if !ferroday_cage_testkit::require::userns() {
        return false;
    }
    let held = Path::new("/usr/bin/dpkg").is_file();
    if !held {
        ferroday_cage_testkit::require::premise_unmet("the host has no dpkg");
    }
    held
}

#[test]
fn a_conffile_the_overlay_replaced_is_kept_by_the_configure_wave() {
    // Run with the waves' own arguments, over a root in the state each wave
    // finds: the package's files laid down, and then the overlay's file over a
    // conffile dpkg has unpacked. The dpkg is the host's, since what it does
    // with a conffile of neither's content is dpkg's own rule.
    if !host_has_dpkg() {
        return;
    }
    let work = Scratch::for_test("bootstrap", "conffile-overlay");
    let root = root_with_database(&work);
    let deb = work.join("tool.deb");
    let shipped = deb_with_conffiles(
        "/etc/tool.conf\n",
        Tar::new()
            .dir("./etc/", 0o755)
            .file("./etc/tool.conf", 0o644, b"as shipped\n"),
    );
    fs::write(&deb, shipped).unwrap();
    fs::write(root.join("etc/tool.conf"), b"as shipped\n").unwrap();

    let map = IdentityMap::Single;
    let deb = deb.to_str().unwrap();
    host_dpkg(&work, &root, &map, &["--force-depends", "--unpack", deb]);
    fs::write(root.join("etc/tool.conf"), b"from the overlay\n").unwrap();
    host_dpkg(&work, &root, &map, &CONFIGURE_ARGS);

    assert_eq!(
        fs::read(root.join("etc/tool.conf")).unwrap(),
        b"from the overlay\n",
    );
    // dpkg keeps the package's version beside the file it left in place.
    assert_eq!(
        fs::read(root.join("etc/tool.conf.dpkg-dist")).unwrap(),
        b"as shipped\n",
    );
    let status = fs::read_to_string(root.join(STATUS)).unwrap();
    assert!(status.contains("Status: install ok installed"), "{status}");
}

#[cfg(feature = "subid")]
#[test]
fn an_entry_dpkg_leaves_as_it_found_is_given_the_owner_its_package_states() {
    // dpkg lays a file again with its package's owner, and keeps a directory
    // that exists and a conffile whose content is the package's, both of which
    // the extraction made as root of the map. The waves run here are the host's
    // own dpkg, so the two are what dpkg leaves rather than what this suite
    // expects it to.
    use std::os::unix::fs::MetadataExt;

    if !host_has_dpkg() || !ferroday_cage_testkit::require::range_map() {
        return;
    }
    let work = ferroday_cage_testkit::scratch::ranged_scratch("stated-owners");
    let root = root_with_database(&work);
    let mut data = Tar::new();
    data.dir("./etc/", 0o755)
        .file_owned("./etc/at.deny", 0o640, 0, 1, b"nobody\n")
        .dir("./usr/", 0o755)
        .file_owned("./usr/at", 0o4755, 1, 1, b"at\n")
        .dir("./var/", 0o755)
        .dir_owned("./var/local/", 0o2775, 0, 50)
        .owner_names("batch", "batch")
        .dir_owned("./var/spool/", 0o770, 4000, 4000);
    let package = deb_with_conffiles("/etc/at.deny\n", &mut data);

    // The extraction as a bootstrap makes it, recording what it lays down.
    let deb = work.join("tool.deb");
    fs::write(&deb, &package).unwrap();
    let mut stated = StatedOwners::new();
    let mut extraction = Extraction::new(&root).unwrap();
    crate::provision::debian::deb::extract_deb(
        &deb,
        &mut fs::File::open(&deb).unwrap(),
        &mut extraction,
        &mut |entry, components| {
            stated.record(components.join(&b'/'), StatedOwner::of(entry), ());
            Ok(Placement::Write)
        },
        &mut || false,
    )
    .expect("the package extracts");
    extraction.finalize().unwrap();
    let tree = open_tree(&root).unwrap();
    let laid: Vec<Stated> = stated
        .laid(&tree, None)
        .expect("the entries are read")
        .into_iter()
        .map(|(entry, ())| entry)
        .collect();

    let map = IdentityMap::Subordinate;
    let deb = deb.to_str().unwrap();
    host_dpkg(&work, &root, &map, &["--force-depends", "--unpack", deb]);
    // The account a package's script created, which its own files name.
    tree.write("etc/passwd", b"root:x:0:0::/:\nbatch:x:300:301::/:\n")
        .unwrap();
    tree.write("etc/group", b"root:x:0:\nbatch:x:301:\n")
        .unwrap();
    give_owners(&laid, &root, &tree, None, &Ownership::new(&map, None))
        .expect("the owners are given");
    host_dpkg(&work, &root, &map, &CONFIGURE_ARGS);

    let caller = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    let held = |path: &str| {
        let meta = fs::symlink_metadata(root.join(path)).unwrap();
        (
            meta.uid() == caller.0,
            meta.gid() == caller.1,
            meta.mode() & 0o7777,
        )
    };
    assert_eq!(held("etc/at.deny"), (true, false, 0o640), "the conffile");
    assert_eq!(held("var/local"), (true, false, 0o2775), "the directory");
    assert_eq!(held("usr/at"), (false, false, 0o4755), "the file");
    assert_eq!(
        held("var/spool"),
        (false, false, 0o770),
        "a named account's"
    );
    // The ids within a map of one range are as far apart on the host as they
    // are in the tree, so the names are what gave the last its owner.
    let uid = |path: &str| fs::symlink_metadata(root.join(path)).unwrap().uid();
    assert_eq!(uid("var/spool") - uid("usr/at"), 300 - 1);
}
