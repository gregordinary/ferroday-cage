//! The bootstraps against a live Debian mirror, which run only where
//! `FERRODAY_CAGE_DEBIAN_NETWORK_TEST` opts in: full and extract-only ones,
//! backports, layered builds, range maps, dated and foreign-architecture
//! bootstraps. Every other module of the suite reaches no network.

use std::path::Path;

use ferroday_cage::provision::debian::{Debian, DebianEvent, Plan, Repository};
use ferroday_cage::provision::{self, Provisioned};

use crate::common;

/// The environment variable that opts into the network-dependent bootstrap
/// tests. They fetch from a live Debian mirror and are off by default, so a
/// plain `cargo test --all-features` — including CI — does not reach the
/// network.
const NETWORK_GATE: &str = "FERRODAY_CAGE_DEBIAN_NETWORK_TEST";

/// Whether the network-dependent tests run: [`NETWORK_GATE`] opts in, and
/// `FERRODAY_CAGE_REQUIRE_NETWORK_TEST` turns not opting in into a failure.
fn network_enabled() -> bool {
    common::require::network_suite(NETWORK_GATE, "the Debian bootstrap tests")
}

#[test]
fn extract_only_bootstraps_a_trixie_tree() {
    if !network_enabled() {
        return;
    }
    let rootfs = common::scratch_dir("debian-extract").join("rootfs");
    let mut debian = Debian::builder("trixie")
        .cache_dir(common::download_cache("debian"))
        .extract_only(true)
        .build()
        .expect("the builder validates");

    let outcome = provision::ensure(&rootfs, &mut debian).expect("the extract-only bootstrap runs");
    assert_eq!(outcome, Provisioned::Created);

    // The base system's files are laid out, merged-usr is in place, and the
    // dpkg database is initialized — but nothing is configured.
    assert!(rootfs.join("usr/bin/dpkg").is_file(), "dpkg is extracted");
    assert!(
        rootfs.join("bin").is_symlink(),
        "merged-usr /bin is a symlink"
    );
    assert!(
        Path::new(&rootfs.join("usr/bin/sh")).is_symlink(),
        "dash provides /usr/bin/sh"
    );
    // The dpkg database is initialized but empty: extract-only runs no
    // maintainer scripts, so nothing is configured.
    assert!(
        rootfs.join("var/lib/dpkg/status").is_file(),
        "the dpkg status database is initialized"
    );
    assert_eq!(
        std::fs::read_to_string(rootfs.join("var/lib/dpkg/status")).unwrap(),
        "",
        "extract-only leaves the status database empty"
    );
    // The setgid shadow helper is laid out (root-owned, as everything is
    // under the single-identity map) but not configured.
    assert!(rootfs.join("usr/sbin/unix_chkpwd").is_file());
}

#[test]
fn backports_supplies_only_what_is_asked_of_it_by_release() {
    // The real archive's own markings: trixie-backports is NotAutomatic and
    // ButAutomaticUpgrades, so beside trixie it supplies nothing a resolution
    // does not ask of it by name and release, as apt resolves the pair.
    if !network_enabled() {
        return;
    }
    let keyring = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/provision/debian/keyring/debian-archive-keyring.gpg"
    );
    let backports = || {
        Repository::builder("trixie-backports")
            .mirror("http://deb.debian.org/debian")
            .keyring(keyring)
            .name("backports")
            .build()
            .expect("the backports repository validates")
    };

    // A package trixie carries that backports carries too: the kernel's
    // metapackage, or one of the long-lived backports otherwise.
    let offered = Debian::builder("trixie-backports")
        .build()
        .expect("the builder validates")
        .available()
        .expect("the backports index is read");
    let kernel = format!(
        "linux-image-{}",
        ferroday_cage::provision::debian::host_architecture()
    );
    let name = [
        kernel.as_str(),
        "systemd",
        "git",
        "curl",
        "cockpit",
        "golang-go",
    ]
    .into_iter()
    .find(|name| offered.contains(name))
    .expect("trixie-backports carries one of the usual backports");

    let plan = Debian::builder("trixie")
        .repository(backports())
        .include([name])
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the merged plan resolves");
    let from_backports: Vec<&str> = plan
        .packages
        .iter()
        .filter(|package| package.archive == 1)
        .map(|package| package.name.as_str())
        .collect();
    assert!(
        from_backports.is_empty(),
        "backports supplied what nothing asked of it: {from_backports:?}",
    );

    let plan = Debian::builder("trixie")
        .repository(backports())
        .include([format!("{name}/trixie-backports")])
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the merged plan resolves");
    let asked = plan
        .packages
        .iter()
        .find(|package| package.name == name)
        .expect("the package asked for is in the plan");
    assert_eq!(asked.archive, 1, "{name} comes from backports");
}

#[test]
fn full_bootstrap_configures_a_runnable_trixie() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        // The full bootstrap runs dpkg inside a cage, which needs user
        // namespaces; the fixture probe reports the skip.
        return;
    };
    let rootfs = common::scratch_dir("debian-full").join("rootfs");
    // The provisioner borrows the progress sink, so both are scoped and
    // dropped before the finished rootfs is exercised.
    {
        let mut progress = |event: DebianEvent<'_>| {
            if let DebianEvent::CommandOutput { bytes, .. } = event {
                use std::io::Write;
                let _ = std::io::stderr().write_all(bytes);
            }
        };
        let mut debian = Debian::builder("trixie")
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian.observe(&mut progress))
            .expect("the full bootstrap runs");
    }

    // The finished rootfs is apt-usable. The release was verified against the
    // embedded archive keyring, and apt depends on debian-archive-keyring, so
    // the sources.list names the keyring that package installed: its upgrades
    // deliver the keys the archive rotates to. No copy is written beside it.
    let sources = std::fs::read_to_string(rootfs.join("etc/apt/sources.list"))
        .expect("the sources.list is written");
    assert!(
        sources.contains("[signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]"),
        "the sources.list names the package's keyring: {sources:?}"
    );
    assert!(
        std::fs::symlink_metadata(rootfs.join("usr/share/keyrings/fcage-archive-keyring.gpg"))
            .is_err(),
        "a default bootstrap writes no keyring of its own",
    );

    // The files the keyring package ships are its own: nothing the bootstrap
    // wrote went over them, so the package's next upgrade has nothing to put
    // back.
    let verify = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/usr/bin/dpkg")
        .args(["--verify", "debian-archive-keyring"])
        .build()
        .expect("the cage builds")
        .output()
        .expect("dpkg runs in the finished rootfs");
    assert!(
        verify.status.success() && verify.stdout.is_empty(),
        "debian-archive-keyring's files are the package's own: {}",
        String::from_utf8_lossy(&verify.stdout),
    );

    // The daemon launcher was a stand-in while packages configured, and the
    // real one is back: dpkg finds its own file unchanged, and no stand-in or
    // saved copy is left.
    let verify = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/usr/bin/dpkg")
        .args(["--verify", "dpkg"])
        .build()
        .expect("the cage builds")
        .output()
        .expect("dpkg runs in the finished rootfs");
    assert!(
        verify.status.success() && verify.stdout.is_empty(),
        "dpkg's files, start-stop-daemon among them, are the package's own: {}",
        String::from_utf8_lossy(&verify.stdout),
    );
    assert!(
        std::fs::symlink_metadata(rootfs.join("usr/sbin/start-stop-daemon.fcage-real")).is_err(),
        "no saved copy of the launcher is left",
    );

    // Every base package reached the installed state; run dpkg in the cage
    // to prove the userland is configured and executable.
    let status = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/usr/bin/dpkg")
        .args(["--list"])
        .build()
        .expect("the cage builds")
        .run()
        .expect("dpkg runs in the finished rootfs");
    assert!(
        status.success(),
        "dpkg --list succeeds in the bootstrapped rootfs"
    );

    // The real proof of the anchor: apt-get update verifies the release from
    // inside the rootfs against the signed-by keyring. A missing or untrusted
    // keyring makes apt exit non-zero here.
    let status = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .network(ferroday_cage::Network::Host)
        .command("/usr/bin/apt-get")
        .args(["update"])
        .build()
        .expect("the cage builds")
        .run()
        .expect("apt-get runs in the finished rootfs");
    assert!(
        status.success(),
        "apt-get update verifies the release against the signed-by trust anchor"
    );
}

#[test]
fn full_bootstrap_applies_a_pre_configure_overlay() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    let scratch = common::scratch_dir("debian-overlay");

    // A rootfs-shaped overlay carrying one configuration file at a path no
    // package owns, so it survives configuration untouched and its presence
    // proves the overlay was laid during the bootstrap.
    let overlay = scratch.join("overlay");
    std::fs::create_dir_all(overlay.join("etc")).unwrap();
    std::fs::write(overlay.join("etc/fcage-overlay.conf"), b"laid-by-overlay\n").unwrap();

    let rootfs = scratch.join("rootfs");
    {
        let mut debian = Debian::builder("trixie")
            .cache_dir(common::download_cache("debian"))
            .pre_configure_overlay(&overlay)
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian).expect("the bootstrap with an overlay runs");
    }

    assert_eq!(
        std::fs::read_to_string(rootfs.join("etc/fcage-overlay.conf")).unwrap(),
        "laid-by-overlay\n",
        "the overlay file is present in the finished rootfs",
    );
}

/// The layered build: a base provisioned once, a component's increment staged
/// over it into a disposable overlay upper, and the base left pristine.
#[test]
fn layered_build_stages_only_the_increment_over_a_pristine_base() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        // stage_layer runs dpkg in a cage, which needs user namespaces.
        return;
    };
    let scratch = common::scratch_dir("debian-layer");
    if !common::require::overlay(&scratch) {
        return;
    }

    // Provision the shared base once, the ordinary way: a configured minbase.
    let base = scratch.join("base");
    {
        let mut debian = Debian::builder("trixie")
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&base, &mut debian).expect("the base bootstrap runs");
    }

    // Stage `hello` as an increment. Its only dependency, libc6, is in the base,
    // so the increment is `hello` alone.
    let upper = scratch.join("upper");
    let reported: std::cell::RefCell<Option<Plan>> = std::cell::RefCell::new(None);
    let layer = {
        let mut sink = |event: DebianEvent<'_>| match event {
            DebianEvent::Resolved { plan, .. } => *reported.borrow_mut() = Some(plan.clone()),
            DebianEvent::CommandOutput { bytes, .. } => {
                use std::io::Write;
                let _ = std::io::stderr().write_all(bytes);
            }
            _ => {}
        };
        let mut debian = Debian::builder("trixie")
            .include(["hello"])
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        debian
            .observe(&mut sink)
            .stage_layer(&base, &upper)
            .expect("the increment stages")
    };

    // The increment omits the base's packages: `hello` is present, and the
    // `libc6` it depends on — configured in the base — is not re-resolved.
    let plan = reported
        .into_inner()
        .expect("a Resolved event carried the plan");
    let names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    assert!(
        names.contains(&"hello"),
        "the increment installs hello: {names:?}"
    );
    assert!(
        !names.contains(&"libc6"),
        "the base's libc6 is assumed satisfied, not re-resolved: {names:?}",
    );

    // The upper holds only the increment's files and dpkg state. `hello`'s binary
    // landed there; the base's own files stayed in the read-only lower.
    assert!(
        upper.join("usr/bin/hello").is_file(),
        "the increment's binary is in the upper",
    );
    assert!(
        !upper.join("usr/bin/dpkg").exists(),
        "the base's files stay in the lower, not copied into the upper",
    );
    // The base's database is unchanged; the merged database dpkg copied up into
    // the upper records the increment installed.
    assert!(
        !std::fs::read_to_string(base.join("var/lib/dpkg/status"))
            .unwrap()
            .contains("Package: hello"),
        "the base's dpkg database is untouched",
    );
    assert!(
        std::fs::read_to_string(upper.join("var/lib/dpkg/status"))
            .unwrap()
            .contains("Package: hello"),
        "the increment's dpkg state landed in the upper",
    );
    // Neither the base's bootstrap nor the increment's waves keep dpkg's log of
    // their run.
    assert!(!base.join("var/log/dpkg.log").exists());
    assert!(!upper.join("var/log/dpkg.log").exists());

    // Build against the merged view: `hello` runs, proving the overlay root joins
    // the base's C library and the increment's binary into one view.
    let status = ferroday_cage::Cage::builder()
        .overlay_rootfs(&base, layer.path())
        .command("/usr/bin/hello")
        .build()
        .expect("the overlay build cage builds")
        .run()
        .expect("hello runs in the build root");
    assert!(
        status.success(),
        "hello runs against the merged base-plus-increment view",
    );

    // Dropping the layer discards the increment; the base stays runnable.
    drop(layer);
    assert!(!upper.exists(), "the layer's upper is removed on drop");
    assert!(
        base.join("usr/bin/dpkg").is_file(),
        "the base is left pristine and intact",
    );
}

/// The range-mapped layered build: the increment is configured under the same
/// subordinate map as its base, and disposal escalates through the map to remove
/// the subordinate-owned upper and the mode-`0` overlay work directory.
#[cfg(feature = "subid")]
#[test]
fn layered_build_under_a_range_map_disposes_of_a_subordinate_owned_upper() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    let scratch = common::scratch_dir("debian-layer-ranged");
    if !common::require::overlay(&scratch) {
        return;
    }
    if !common::require::range_map() {
        return;
    }

    // The base and its layer share the subordinate identity map, as they must.
    let base = scratch.join("base");
    {
        let mut debian = Debian::builder("trixie")
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&base, &mut debian).expect("the range-mapped base bootstrap runs");
    }

    // The caller's overlay writes beneath `/var/mail`, which the base holds at
    // `root:mail` with the set-group-ID bit, so the upper has to carry that
    // directory up to hold the file.
    let overlay = scratch.join("overlay");
    std::fs::create_dir_all(overlay.join("var/mail")).unwrap();
    std::fs::write(overlay.join("var/mail/note"), b"from the overlay\n").unwrap();

    let upper = scratch.join("upper");
    let layer = {
        let mut progress = |event: DebianEvent<'_>| {
            if let DebianEvent::CommandOutput { bytes, .. } = event {
                use std::io::Write;
                let _ = std::io::stderr().write_all(bytes);
            }
        };
        let mut debian = Debian::builder("trixie")
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .include(["hello"])
            .pre_configure_overlay(&overlay)
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        debian
            .observe(&mut progress)
            .stage_layer(&base, &upper)
            .expect("the range-mapped increment stages")
    };

    // The increment configured under the map: hello's binary is in the upper,
    // owned by a real mapped id rather than the flattened caller id.
    assert!(
        upper.join("usr/bin/hello").is_file(),
        "the increment is in the upper"
    );

    // The build runs under the same map, seeing the merged view.
    let status = ferroday_cage::Cage::builder()
        .overlay_rootfs(&base, layer.path())
        .identity_map(ferroday_cage::IdentityMap::Subordinate)
        .command("/usr/bin/hello")
        .build()
        .expect("the overlay build cage builds")
        .run()
        .expect("hello runs in the range-mapped build root");
    assert!(
        status.success(),
        "hello runs in the range-mapped build root"
    );

    // The directory the overlay was carried beneath keeps the owner, group and
    // mode the base holds it at, in the merged view, as the overlay's own
    // copy-up would have kept them.
    assert!(
        upper.join("var/mail/note").is_file(),
        "carried into the upper"
    );
    let mail = |cage: ferroday_cage::CageBuilder| {
        let output = cage
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .command("/usr/bin/stat")
            .args(["-c", "%U:%G %a", "/var/mail"])
            .build()
            .expect("the cage builds")
            .output()
            .expect("stat runs");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let held = mail(ferroday_cage::Cage::builder().rootfs(&base));
    assert_eq!(held, "root:mail 2775\n", "the base's own /var/mail");
    assert_eq!(
        mail(ferroday_cage::Cage::builder().overlay_rootfs(&base, layer.path())),
        held,
        "the merged view's /var/mail is the base's",
    );

    // Disposal escalates through the map: the subordinate-owned upper and the
    // mode-`0` overlay work directory beside it are both removed, where a plain
    // caller-side delete could touch neither.
    drop(layer);
    assert!(
        !upper.exists(),
        "the subordinate-owned upper is removed on drop through the identity map",
    );
    assert!(base.join("usr/bin/dpkg").is_file(), "the base is intact");
}

/// The range-mapped bootstrap: real ownership, no reconciliation artifacts,
/// and a rootfs that needs — and gets — the map-assisted removal.
#[cfg(feature = "subid")]
#[test]
fn full_bootstrap_under_a_range_map_carries_real_ownership() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::range_map() {
        return;
    }
    // The root holds directories `daemon` owns, which a plain clearing of an
    // earlier run's tree could not remove.
    let scratch = common::ranged_scratch("debian-full-ranged");
    let rootfs = scratch.join("rootfs");
    {
        let mut progress = |event: DebianEvent<'_>| {
            if let DebianEvent::CommandOutput { bytes, .. } = event {
                use std::io::Write;
                let _ = std::io::stderr().write_all(bytes);
            }
        };
        let mut debian = Debian::builder("trixie")
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            // Ships a directory, a conffile and a set-id program that belong to
            // `daemon`.
            .include(["at"])
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian.observe(&mut progress))
            .expect("the range-mapped bootstrap runs");
    }

    // No single-identity reconciliation happened: the statoverride seed is
    // absent, and base-passwd's shadow helper carries its real non-root
    // group — the base gid mapped through the subordinate allocation —
    // rather than the flattened root.
    assert!(
        !rootfs.join("var/lib/dpkg/statoverride").exists(),
        "a range-mapped bootstrap seeds no statoverride"
    );
    let meta = std::fs::metadata(rootfs.join("usr/sbin/unix_chkpwd"))
        .expect("the shadow helper is laid out");
    use std::os::unix::fs::MetadataExt;
    // Flattened ownership would leave the file with the caller's own gid;
    // the real shadow gid lands inside the subordinate allocation instead.
    assert_ne!(
        meta.gid(),
        rustix::process::getegid().as_raw(),
        "the shadow helper's group is a real mapped id, not the flattened caller gid",
    );

    // The finished rootfs is runnable under the same map.
    let status = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/usr/bin/dpkg")
        .args(["--list"])
        .identity_map(ferroday_cage::IdentityMap::Subordinate)
        .build()
        .expect("the cage builds")
        .run()
        .expect("dpkg runs in the finished rootfs");
    assert!(status.success());

    // What dpkg keeps as it finds it has the package's owner all the same: a
    // directory the extraction made before dpkg ran, and a conffile whose
    // content is the package's.
    let owned = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/usr/bin/stat")
        .args(["-c", "%n %U:%G %a"])
        .args(["/var/spool/cron/atjobs", "/etc/at.deny", "/usr/bin/at"])
        .identity_map(ferroday_cage::IdentityMap::Subordinate)
        .build()
        .expect("the cage builds")
        .output()
        .expect("stat runs");
    assert_eq!(
        String::from_utf8_lossy(&owned.stdout),
        "/var/spool/cron/atjobs daemon:daemon 1770\n\
         /etc/at.deny root:daemon 640\n\
         /usr/bin/at daemon:daemon 6755\n",
    );

    // Real ownership puts parts of a tree beyond the plain caller: a directory
    // owned by a mapped non-root id refuses the unlinks inside it.
    provision::remove(&rootfs).expect("the removal succeeds");
    assert!(!rootfs.exists());
}

/// A dated bootstrap: the accounts its scripts create carry the epoch's day,
/// and the root keeps no record of the run and no machine id it generated.
///
/// Range-mapped because `systemd`, which writes the machine id and creates
/// accounts with `systemd-sysusers`, assigns ownership the single-identity map
/// cannot represent.
#[cfg(feature = "subid")]
#[test]
fn a_dated_bootstrap_keeps_the_epoch_and_no_record_of_its_run() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::range_map() {
        return;
    }
    const EPOCH: i64 = 1_700_000_000;
    let scratch = common::scratch_dir("debian-dated");
    let rootfs = scratch.join("rootfs");
    {
        let mut debian = Debian::builder("trixie")
            .include(["systemd", "dbus"])
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .source_date_epoch(EPOCH)
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian).expect("the dated bootstrap runs");
    }

    // Every account records its last password change as the epoch's day:
    // those `pwconv` converts, those `useradd` creates, and those
    // `systemd-sysusers` creates alike. Without the epoch each is the build day.
    let shadow = std::fs::read_to_string(rootfs.join("etc/shadow")).expect("the shadow file reads");
    let day = (EPOCH / 86_400).to_string();
    let accounts: Vec<&str> = shadow.lines().collect();
    assert!(
        accounts.len() > 10,
        "the base system created its accounts: {shadow}"
    );
    for account in accounts {
        assert_eq!(
            account.split(':').nth(2),
            Some(day.as_str()),
            "{account} is dated by the epoch",
        );
    }

    // What the waves recorded of their run is gone, and the machine id a script
    // generated is left empty for the machine the root is deployed to.
    for record in [
        "var/log/dpkg.log",
        "var/log/alternatives.log",
        "var/cache/ldconfig/aux-cache",
        "var/lib/dbus/machine-id",
    ] {
        assert!(
            std::fs::symlink_metadata(rootfs.join(record)).is_err(),
            "{record} is not kept",
        );
    }
    assert_eq!(
        std::fs::read(rootfs.join("etc/machine-id")).expect("systemd's machine id file is kept"),
        b"",
    );

    provision::remove(&rootfs).expect("the removal succeeds");
}

/// A bootstrap dated in 1970's first day, `SOURCE_DATE_EPOCH=0` being a common
/// pipeline value: no account demands a new password at its next login.
///
/// shadow's tools leave the last-change field empty for that day, and
/// `systemd-sysusers` writes it as a zero, which `shadow(5)` reads as that
/// demand. The bootstrap records every one of them as `useradd` does.
#[cfg(feature = "subid")]
#[test]
fn a_bootstrap_dated_in_the_first_day_of_1970_records_no_date() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::range_map() {
        return;
    }
    let scratch = common::scratch_dir("debian-dated-day-zero");
    let rootfs = scratch.join("rootfs");
    {
        let mut debian = Debian::builder("trixie")
            .include(["systemd", "dbus"])
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .source_date_epoch(0)
            .cache_dir(common::download_cache("debian"))
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian).expect("the dated bootstrap runs");
    }

    let shadow = std::fs::read_to_string(rootfs.join("etc/shadow")).expect("the shadow file reads");
    assert!(
        shadow
            .lines()
            .any(|line| line.starts_with("systemd-network:")),
        "systemd-sysusers created its accounts: {shadow}"
    );
    for account in shadow.lines() {
        assert_eq!(
            account.split(':').nth(2),
            Some(""),
            "{account} records no date"
        );
    }

    provision::remove(&rootfs).expect("the removal succeeds");
}

/// An i386 bootstrap on an amd64 host, which runs the target natively, under
/// the network filter every wave carries.
///
/// A 32-bit glibc program creates its sockets through `socketcall`, which the
/// filter answers as a family the kernel does not offer, and the shadow
/// suite's account tools read that answer as auditing being absent.
/// uuid-runtime's script creates a system account with them, so the package
/// configures and the account exists.
#[cfg(target_arch = "x86_64")]
#[test]
fn an_i386_bootstrap_creates_the_accounts_its_scripts_ask_for() {
    if !network_enabled() {
        return;
    }
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() {
        return;
    }
    let rootfs = common::scratch_dir("debian-i386").join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("i386")
        .include(["uuid-runtime"])
        .cache_dir(common::download_cache("debian"))
        .build()
        .expect("the builder validates");
    if let Err(error) = provision::ensure(&rootfs, &mut debian) {
        let chain = ferroday_cage::ErrorChain::new(&error).to_string();
        // ENOEXEC: a kernel built or booted without IA32 emulation executes
        // no 32-bit binary at all.
        if chain.contains("os error 8") {
            common::require::premise_unmet(format!("this host runs no i386 binary: {chain}"));
            return;
        }
        panic!("the i386 bootstrap runs: {chain}");
    }

    let passwd =
        std::fs::read_to_string(rootfs.join("etc/passwd")).expect("the account database reads");
    assert!(
        passwd.lines().any(|line| line.starts_with("uuidd:")),
        "uuid-runtime's script created its account: {passwd}"
    );
}
