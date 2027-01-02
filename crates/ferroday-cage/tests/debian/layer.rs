//! Resolving and staging a layer over a configured base: what it installs
//! and leaves to the base, and what a failed stage leaves behind.

use std::path::Path;

use ferroday_cage::provision::debian::{Debian, DebianError, Plan, Repository, RepositoryRank};

use super::common::deb_repo::{Pkg, Tar, deb, write_repo};
use crate::{Watching, at_version, common, payload};

#[test]
fn resolve_layer_omits_the_base_packages() {
    // A layered resolution treats the base's configured set as satisfied and
    // returns only the increment. The base's dpkg status lists `base` and
    // `libdep` installed; resolving an include that depends on `libdep` yields
    // just the include, while a full resolution of the same repository draws in
    // the base packages it stands on. The contrast is the whole point of the
    // assume-installed seed.
    let dir = common::scratch_dir("debian-resolve-layer");

    let base_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let libdep_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/lib/libdep.so", 0o644, b"lib\n")
        .finish();
    let tool_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/tool", 0o755, b"#!/bin/true\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", deb(&base_data), "libdep"),
            Pkg::ordinary("libdep", deb(&libdep_data)),
            Pkg::ordinary("tool", deb(&tool_data)).depending_on("libdep"),
        ],
    );

    // A base whose dpkg status database records the base packages configured.
    let base_dir = dir.join("base");
    let dpkg = base_dir.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    std::fs::write(
        dpkg.join("status"),
        "Package: base\nStatus: install ok installed\nVersion: 1.0\n\n\
         Package: libdep\nStatus: install ok installed\nVersion: 1.0\n",
    )
    .unwrap();

    let mut layered = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .include(["tool"])
        .build()
        .expect("the builder validates");
    let plan = layered
        .resolve_layer(&base_dir)
        .expect("the layer resolves");
    let names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        ["tool"],
        "the increment is the include alone; the base's `libdep` dependency and \
         seed packages are assumed satisfied",
    );

    // The same repository resolved as a full bootstrap draws in the base seed and
    // the dependency the layer left to the base.
    let mut full = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .include(["tool"])
        .build()
        .expect("the builder validates");
    let mut full_names: Vec<_> = full
        .resolve()
        .expect("the full plan resolves")
        .packages
        .iter()
        .map(|p| p.name.clone())
        .collect();
    full_names.sort();
    assert_eq!(
        full_names,
        ["base", "libdep", "tool"],
        "a full bootstrap installs the base seed and the shared dependency",
    );
}

#[test]
fn resolve_layer_requires_a_configured_base() {
    // A base layer that is not a configured bootstrap — no status database, or an
    // empty one from an extract-only tree — is refused rather than treated as an
    // empty base, which would draw the whole base system into the increment.
    let dir = common::scratch_dir("debian-layer-base-check");
    let base_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base_data), "")],
    );

    // No status database at all.
    let missing = dir.join("no-base");
    std::fs::create_dir_all(&missing).unwrap();
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .include(["base"])
        .build()
        .expect("the builder validates");
    match debian.resolve_layer(&missing) {
        Err(DebianError::Config { reason, .. }) => {
            assert!(reason.contains("no dpkg status database"), "{reason}");
        }
        other => panic!("a base with no dpkg status database is refused: {other:?}"),
    }
}

#[test]
fn resolve_layer_holds_the_merged_root_to_every_dependency() {
    // The base has libcore 1.0 configured. app-new needs 2.0, so the layer
    // upgrades libcore, and the upgrade replaces the 1.0 that app-old needs
    // exactly: no plan installs both, whichever the install list names first.
    // A package the base keeps whose dependency the upgrade breaks is upgraded
    // with it, where the archive offers a version that works beside it.
    let dir = common::scratch_dir("debian-layer-merged-root");
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            at_version("libcore", "2.0", payload("libcore")),
            Pkg::ordinary("app-old", payload("app-old")).depending_on("libcore (= 1.0)"),
            Pkg::ordinary("app-new", payload("app-new")).depending_on("libcore (>= 2.0)"),
            at_version("dep", "1.1", payload("dep")).depending_on("libcore (= 2.0)"),
        ],
    );
    let base = |name: &str, status: &str| {
        let base = dir.join(name);
        std::fs::create_dir_all(base.join("var/lib/dpkg")).unwrap();
        std::fs::write(base.join("var/lib/dpkg/status"), status).unwrap();
        base
    };
    let layered = |base: &Path, includes: &[&str]| {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(mirror.clone())
            .trust_unsigned(true)
            .include(includes.iter().copied())
            .build()
            .expect("the builder validates")
            .resolve_layer(base)
    };

    let libcore = base(
        "base-libcore",
        "Package: libcore\nStatus: install ok installed\nVersion: 1.0\n",
    );
    for includes in [["app-new", "app-old"], ["app-old", "app-new"]] {
        match layered(&libcore, &includes) {
            Err(DebianError::Resolve { reason, .. }) => assert_eq!(
                reason,
                "app-old requires \"libcore (= 1.0)\", and the increment replaces libcore 1.0 \
                 with 2.0, leaving nothing that satisfies it (offered: \"libcore 2.0 in the \
                 increment\")",
                "{includes:?}",
            ),
            other => panic!("{includes:?}: expected the merged root refused, got {other:?}"),
        }
    }

    let dependent = base(
        "base-dependent",
        "Package: libcore\nStatus: install ok installed\nVersion: 1.0\n\n\
         Package: dep\nStatus: install ok installed\nVersion: 1.0\nDepends: libcore (= 1.0)\n",
    );
    let plan = layered(&dependent, &["app-new"]).expect("dep is upgraded with libcore");
    let planned: Vec<(&str, &str)> = plan
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    assert_eq!(
        planned,
        [("app-new", "1.0"), ("dep", "1.1"), ("libcore", "2.0")]
    );
}

#[test]
fn a_ranked_repository_upgrades_only_what_it_supplied_to_the_base() {
    // The base holds trixie's library, and a toolchain the vendor supplied.
    // The vendor's archive carries a newer version of both, and marks its
    // release as nothing.
    let dir = common::scratch_dir("debian-layer-repository-rank");
    let library = at_version("library", "1.0", payload("library"));
    let primary = write_repo(&dir.join("primary"), "trixie", "amd64", &[library]);
    let vendor = write_repo(
        &dir.join("vendor"),
        "vendor",
        "amd64",
        &[
            at_version("library", "2.0", payload("library")),
            at_version("toolchain", "2.0", payload("toolchain")),
            Pkg::ordinary("any-library", payload("any-library")).depending_on("library"),
            Pkg::ordinary("new-library", payload("new-library")).depending_on("library (>= 2.0)"),
            Pkg::ordinary("new-toolchain", payload("new-toolchain"))
                .depending_on("toolchain (>= 2.0)"),
        ],
    );
    let base = dir.join("base");
    std::fs::create_dir_all(base.join("var/lib/dpkg")).unwrap();
    std::fs::write(
        base.join("var/lib/dpkg/status"),
        "Package: library\nStatus: install ok installed\nVersion: 1.0\n\n\
         Package: toolchain\nStatus: install ok installed\nVersion: 1.0\n",
    )
    .unwrap();
    let layered = |rank: Option<RepositoryRank>, include: &str| {
        let mut repository = Repository::builder("vendor")
            .mirror(vendor.clone())
            .trust_unsigned(true);
        if let Some(rank) = rank {
            repository = repository.rank(rank);
        }
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(primary.clone())
            .trust_unsigned(true)
            .repository(repository.build().expect("the repository validates"))
            .include([include])
            .build()
            .expect("the builder validates")
            .resolve_layer(&base)
            .map(|plan| {
                let planned = plan.packages.iter();
                planned.map(|p| p.name.clone()).collect::<Vec<_>>()
            })
    };
    let on_request = Some(RepositoryRank::OnRequest);
    let upgrades = Some(RepositoryRank::AutomaticUpgrades);

    for rank in [None, on_request, upgrades] {
        let planned = layered(rank, "any-library").expect("the base has the library");
        assert_eq!(planned, ["any-library"], "{rank:?}");
    }
    // trixie supplied the library, so a ranked vendor does not replace it.
    let planned = layered(None, "new-library").expect("unranked, the vendor replaces it");
    assert_eq!(planned, ["library", "new-library"]);
    for rank in [on_request, upgrades] {
        let refused = layered(rank, "new-library").expect_err("nothing may upgrade the library");
        assert!(matches!(refused, DebianError::Resolve { .. }), "{refused}");
    }
    // The vendor supplied the toolchain, which one of the two ranks upgrades.
    let planned = layered(upgrades, "new-toolchain").expect("the toolchain is upgraded");
    assert_eq!(planned, ["new-toolchain", "toolchain"]);
    let refused = layered(on_request, "new-toolchain").expect_err("the rank upgrades nothing");
    assert!(matches!(refused, DebianError::Resolve { .. }), "{refused}");
}

#[test]
fn stage_layer_empty_increment_stages_without_configuring() {
    // When every requested package is already in the base, the increment is
    // empty: stage_layer installs nothing, launches no dpkg wave, and returns a
    // build layer whose upper holds only the pre-configure overlay. This
    // exercises the empty-increment path hermetically — it runs no cage — so it
    // needs no network or real dpkg; it skips only where the overlay preflight
    // reports the host cannot overlay.
    // The host's own architecture, so a full bootstrap meets no
    // foreign-architecture preflight on a host other than amd64.
    let arch = ferroday_cage::provision::debian::host_architecture();
    let dir = common::scratch_dir("debian-empty-layer");
    if !common::require::overlay(&dir) {
        return;
    }
    let base_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        &arch,
        &[Pkg::required("base", deb(&base_data), "")],
    );

    // A configured base carrying `base`, the only package the layer requests.
    let base_dir = dir.join("base");
    let dpkg = base_dir.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    std::fs::write(
        dpkg.join("status"),
        "Package: base\nStatus: install ok installed\nVersion: 1.0\n",
    )
    .unwrap();

    // The caller's configuration of the build root, which applies whether or
    // not anything needed installing.
    let overlay = dir.join("overlay");
    std::fs::create_dir_all(overlay.join("etc")).unwrap();
    std::fs::write(overlay.join("etc/build.conf"), b"jobs=4\n").unwrap();
    std::fs::write(overlay.join("etc/machine-id"), b"0123456789abcdef\n").unwrap();

    // An upper of the caller's own, at a mode no root has, which is the one the
    // merged view would show for `/`.
    let upper = dir.join("upper");
    std::fs::create_dir(&upper).unwrap();
    common::set_mode(&upper, 0o700);
    let layer = {
        let mut debian = Debian::builder("trixie")
            .architecture(&arch)
            .mirror(mirror)
            .trust_unsigned(true)
            .include(["base"])
            .pre_configure_overlay(&overlay)
            .build()
            .expect("the builder validates");
        debian
            .stage_layer(&base_dir, &upper)
            .expect("an empty increment stages without configuring")
    };
    assert_eq!(layer.path(), upper.as_path());
    assert!(
        upper.is_dir(),
        "the upper exists even for an empty increment"
    );
    assert_eq!(
        std::fs::read(upper.join("etc/build.conf")).unwrap(),
        b"jobs=4\n",
        "the overlay is laid into an empty increment as into any other",
    );
    // So is what comes after the waves an increment of something runs: a root
    // keeps no machine id, and its root directory is a rootfs's.
    assert_eq!(
        std::fs::read(upper.join("etc/machine-id")).unwrap(),
        b"",
        "a machine id is emptied as it is after a wave",
    );
    assert_eq!(
        common::mode_of(&upper),
        0o755,
        "the root's own mode is the one any increment leaves",
    );
    // Nothing a wave writes is there: no package was installed.
    assert!(!upper.join("var/lib/dpkg").exists());
    drop(layer);
    assert!(
        !upper.exists(),
        "the empty layer's upper is removed on drop"
    );
}

#[test]
fn a_plan_is_the_increment_a_layered_build_installs() {
    // A plan set alongside a base layer describes the increment. The layered
    // path read no plan at all and `plan()` forbids `include()`, so the seed was
    // empty: `stage_layer` returned a build layer over an empty upper having
    // installed nothing, and `resolve_layer` reported that same empty closure.
    // The host's own architecture, so a full bootstrap meets no
    // foreign-architecture preflight on a host other than amd64.
    let arch = ferroday_cage::provision::debian::host_architecture();
    let dir = common::scratch_dir("debian-layer-plan");
    if !common::require::overlay(&dir) {
        return;
    }
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        &arch,
        &[
            Pkg::required("base", payload("base"), ""),
            Pkg::ordinary("extra", payload("extra")),
        ],
    );

    // A configured base carrying only `base`.
    let base_dir = dir.join("base");
    let dpkg = base_dir.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    std::fs::write(
        dpkg.join("status"),
        "Package: base\nStatus: install ok installed\nVersion: 1.0\n",
    )
    .unwrap();

    let layered = |plan: Option<Plan>| {
        let mut builder = Debian::builder("trixie")
            .architecture(&arch)
            .mirror(mirror.clone())
            .trust_unsigned(true)
            .cache_dir(dir.join("cache"));
        builder = match plan {
            Some(plan) => builder.plan(plan),
            None => builder.include(["extra"]),
        };
        builder.build().expect("the builder validates")
    };

    let plan = layered(None)
        .resolve_layer(&base_dir)
        .expect("the increment resolves");
    assert_eq!(
        plan.packages
            .iter()
            .map(|package| package.name.clone())
            .collect::<Vec<_>>(),
        ["extra"],
        "the base already carries `base`, so the increment is `extra` alone",
    );

    // The plan is what the layered resolve answers with, rather than a closure
    // resolved from an empty seed.
    let answered = layered(Some(plan.clone()))
        .resolve_layer(&base_dir)
        .expect("a configured plan needs no archive to answer");
    assert_eq!(
        answered
            .packages
            .iter()
            .map(|package| package.name.clone())
            .collect::<Vec<_>>(),
        ["extra"],
    );

    // And it is what staging installs. The configure wave needs a real dpkg in
    // the base, which this fixture has none of, so the call fails there -- what
    // this asserts is that the increment's package was fetched, which an empty
    // layer would not have done.
    let watcher = Watching::default();
    let asked = std::sync::Arc::clone(&watcher.asked);
    let mut staging = Debian::builder("trixie")
        .architecture(&arch)
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .plan(plan)
        .fetcher(watcher)
        .build()
        .expect("the builder validates");
    let _ = staging.stage_layer(&base_dir, dir.join("upper"));
    let urls = asked.lock().unwrap().clone();
    assert!(
        urls.iter()
            .any(|url| url.contains("/pool/") && url.contains("extra")),
        "the plan's package was never fetched: {urls:?}",
    );
}

#[test]
fn a_failed_stage_layer_disposes_of_the_upper_it_created() {
    // stage_layer creates the upper before it resolves, and a failure hands the
    // caller no BuildLayer to drop — so the upper it created has to go with the
    // failure, or a partly-installed increment (and the download cache beside
    // it) is orphaned with nothing that knows to remove it.
    //
    // The failure is an include the archive does not carry, which is refused
    // after the upper exists and before anything is downloaded.
    let dir = common::scratch_dir("debian-failed-layer");
    if !common::require::overlay(&dir) {
        return;
    }
    let base_data = Tar::new().file("./usr/bin/x", 0o755, b"ok\n").finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base_data), "")],
    );

    let base_dir = dir.join("base");
    let dpkg = base_dir.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    std::fs::write(
        dpkg.join("status"),
        "Package: base\nStatus: install ok installed\nVersion: 1.0\n",
    )
    .unwrap();

    let upper = dir.join("upper");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .include(["nonesuch"])
        .build()
        .expect("the builder validates");
    debian
        .stage_layer(&base_dir, &upper)
        .expect_err("an unknown include fails the staging");

    assert!(!upper.exists(), "a failed staging left its upper behind");
    assert!(
        !dir.join("upper.fcage-debs").exists(),
        "a failed staging left its package cache behind",
    );
    assert_eq!(common::entries(&dir), ["base", "repo"]);
}

#[test]
fn an_increment_is_staged_into_a_directory_apart_from_its_base() {
    // The base given as its own upper, or an upper inside it, is refused
    // before anything is made or fetched: the increment would be written over
    // the base, and the layer the call returns removes its upper when dropped.
    // The host's own architecture, so a full bootstrap meets no
    // foreign-architecture preflight on a host other than amd64.
    let arch = ferroday_cage::provision::debian::host_architecture();
    let dir = common::scratch_dir("debian-layer-apart");
    let base = dir.join("base");
    let dpkg = base.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    let status = "Package: base\nStatus: install ok installed\nVersion: 1.0\n";
    std::fs::write(dpkg.join("status"), status).unwrap();

    for (upper, words) in [
        (base.clone(), " is the base "),
        (base.join("upper"), " lies inside the base "),
    ] {
        let mut debian = Debian::builder("trixie")
            .architecture(&arch)
            .mirror("https://mirror.invalid/debian")
            .trust_unsigned(true)
            .build()
            .expect("the builder validates");
        let err = debian
            .stage_layer(&base, &upper)
            .expect_err("an upper that is not apart from its base is refused");
        let text = ferroday_cage::ErrorChain::new(&err).to_string();
        assert!(text.contains(words), "{text}");
    }
    assert_eq!(common::entries(&dir), ["base"]);
    assert_eq!(common::entries(&base), ["var"]);
    assert_eq!(
        std::fs::read_to_string(dpkg.join("status")).unwrap(),
        status
    );
}

#[test]
fn an_increment_is_staged_once_into_an_upper() {
    // A second increment is resolved over the base alone. Staged into the upper
    // the first one is in, it lays again what the two share, and one that
    // conflicts with it fails in dpkg with the wave half unpacked.
    // The host's own architecture, so a full bootstrap meets no
    // foreign-architecture preflight on a host other than amd64.
    let arch = ferroday_cage::provision::debian::host_architecture();
    let dir = common::scratch_dir("debian-layer-twice");
    let status = "Package: base\nStatus: install ok installed\nVersion: 1.0\n";
    let (base, upper) = (dir.join("base"), dir.join("upper"));
    for tree in [&base, &upper] {
        std::fs::create_dir_all(tree.join("var/lib/dpkg")).unwrap();
        std::fs::write(tree.join("var/lib/dpkg/status"), status).unwrap();
    }

    let watcher = Watching::default();
    let asked = std::sync::Arc::clone(&watcher.asked);
    let mut debian = Debian::builder("trixie")
        .architecture(&arch)
        .mirror("https://mirror.invalid/debian")
        .trust_unsigned(true)
        .fetcher(watcher)
        .build()
        .expect("the builder validates");
    let err = debian
        .stage_layer(&base, &upper)
        .expect_err("the upper holds an increment already");
    let text = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(
        text.contains("already holds an increment's dpkg database"),
        "{text}"
    );
    assert!(asked.lock().unwrap().is_empty(), "nothing was fetched");
    assert_eq!(common::entries(&dir), ["base", "upper"]);
    assert_eq!(
        std::fs::read_to_string(upper.join("var/lib/dpkg/status")).unwrap(),
        status,
        "the first increment is as it was",
    );
}
